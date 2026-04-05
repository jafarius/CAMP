"""Transparency log with Merkle tree inclusion proofs (RFC 6962 compliant)."""

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from .models import TransparencyRecord

logger = logging.getLogger(__name__)

_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def _leaf_hash(data: bytes) -> str:
    return hashlib.sha256(_LEAF_PREFIX + data).hexdigest()


def _internal_hash(left: str, right: str) -> str:
    return hashlib.sha256(_NODE_PREFIX + bytes.fromhex(left) + bytes.fromhex(right)).hexdigest()


def _merkle_root(leaf_hashes: List[str]) -> str:
    if not leaf_hashes:
        return hashlib.sha256(b"").hexdigest()
    current = leaf_hashes[:]
    while len(current) > 1:
        next_level = []
        for i in range(0, len(current), 2):
            left = current[i]
            if i + 1 < len(current):
                right = current[i + 1]
            else:
                next_level.append(left)
                continue
            next_level.append(_internal_hash(left, right))
        if len(next_level) == len(current):
            break
        current = next_level
    return current[0] if current else hashlib.sha256(b"").hexdigest()


class MerkleTree:
    """RFC 6962-compliant Merkle tree. Odd leaves are promoted, not duplicated."""

    def __init__(self, leaf_hashes: List[str]):
        self.leaf_hashes = leaf_hashes[:]
        self.tree = self._build(leaf_hashes)

    def _build(self, leaves: List[str]) -> List[List[str]]:
        if not leaves:
            return [[]]
        tree = [leaves[:]]
        current = leaves[:]
        while len(current) > 1:
            next_level = []
            for i in range(0, len(current), 2):
                left = current[i]
                if i + 1 < len(current):
                    right = current[i + 1]
                    next_level.append(_internal_hash(left, right))
                else:
                    next_level.append(left)
            tree.append(next_level)
            current = next_level
        return tree

    def root(self) -> str:
        if not self.tree or not self.tree[-1]:
            return hashlib.sha256(b"").hexdigest()
        return self.tree[-1][0]

    def inclusion_proof(self, index: int) -> Optional[Dict[str, Any]]:
        if index < 0 or index >= len(self.leaf_hashes):
            return None
        proof = []
        idx = index
        for level in self.tree[:-1]:
            if idx % 2 == 0:
                sibling_idx = idx + 1
                if sibling_idx < len(level):
                    proof.append({"hash": level[sibling_idx], "position": "right"})
                else:
                    idx //= 2
                    continue
            else:
                proof.append({"hash": level[idx - 1], "position": "left"})
            idx //= 2
        return {"proof": proof, "root": self.root(), "leaf_index": index}


def verify_inclusion(leaf: str, proof: Dict[str, Any]) -> bool:
    """Verify a leaf is included in a Merkle tree given an inclusion proof."""
    try:
        current = leaf
        for step in proof["proof"]:
            if step["position"] == "left":
                current = _internal_hash(step["hash"], current)
            else:
                current = _internal_hash(current, step["hash"])
        return bool(current == proof["root"])
    except (ValueError, KeyError, TypeError):
        return False


class TransparencyLog:
    """Append-only transparency log with Merkle tree inclusion proofs."""

    def __init__(self) -> None:
        self.entries: List[TransparencyRecord] = []
        self._leaf_hashes: List[str] = []
        self._root_hash: Optional[str] = None

    def _canonical_bytes(self, obj: Any) -> bytes:
        if isinstance(obj, dict):
            data = obj
        else:
            data = obj.model_dump(exclude_none=True)

        def default_handler(o):
            if isinstance(o, datetime):
                return o.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            raise TypeError

        return json.dumps(
            data, sort_keys=True, separators=(",", ":"), default=default_handler
        ).encode("utf-8")

    def submit(self, obj: Any, obj_type: str) -> TransparencyRecord:
        """Submit an object to the log, returning a TransparencyRecord."""
        obj_bytes = self._canonical_bytes(obj)
        obj_hash = hashlib.sha256(obj_bytes).hexdigest()
        self._leaf_hashes.append(obj_hash)
        index = len(self.entries)
        tree = MerkleTree(self._leaf_hashes)
        self._root_hash = tree.root()
        record = TransparencyRecord(
            log_index=index,
            object_hash=obj_hash,
            object_type=obj_type,
            timestamp=datetime.now(timezone.utc),
            inclusion_proof=tree.inclusion_proof(index),
        )
        self.entries.append(record)
        logger.info("Log entry %d: %s hash=%s", index, obj_type, obj_hash[:16])
        return record

    def verify_entry(self, index: int) -> bool:
        if index < 0 or index >= len(self.entries):
            return False
        record = self.entries[index]
        if not record.inclusion_proof:
            return False
        return verify_inclusion(record.object_hash, record.inclusion_proof)

    def verify_all(self) -> bool:
        return all(self.verify_entry(i) for i in range(len(self.entries)))

    def root_hash(self) -> str:
        if self._root_hash is not None:
            return self._root_hash
        if not self._leaf_hashes:
            return hashlib.sha256(b"").hexdigest()
        self._root_hash = _merkle_root(self._leaf_hashes)
        return self._root_hash

    def add_leaf_hash(self, obj_hash: str) -> None:
        """Add a pre-computed leaf hash without full submission (for loading)."""
        self._leaf_hashes.append(obj_hash)
        self._root_hash = _merkle_root(self._leaf_hashes)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entries": [e.model_dump(exclude_none=True) for e in self.entries],
        }

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "TransparencyLog":
        log = cls()
        for entry_data in data.get("entries", []):
            entry = TransparencyRecord(**entry_data)
            log.entries.append(entry)
            log.add_leaf_hash(entry.object_hash)
        return log
