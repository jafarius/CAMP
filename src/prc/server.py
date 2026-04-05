"""Networked transparency log server with SQLite persistence and signed tree heads."""

import hashlib
import json
import logging
import sqlite3
import time
from contextlib import contextmanager
from typing import Any, Dict, List, Optional, Tuple

from prc.crypto import generate_key_pair, sign
from prc.log import MerkleTree, verify_inclusion

logger = logging.getLogger(__name__)


class SignedTreeHead:
    def __init__(self, tree_size: int, timestamp: float, root_hash: str, signature: str):
        self.tree_size = tree_size
        self.timestamp = timestamp
        self.root_hash = root_hash
        self.signature = signature

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tree_size": self.tree_size,
            "timestamp": self.timestamp,
            "root_hash": self.root_hash,
            "signature": self.signature,
        }

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "SignedTreeHead":
        return cls(
            tree_size=d["tree_size"],
            timestamp=d["timestamp"],
            root_hash=d["root_hash"],
            signature=d["signature"],
        )


class LogServer:
    """Persistent transparency log server with SQLite backend and signed tree heads."""

    def __init__(self, db_path: str, server_key_hex: Optional[str] = None):
        self.db_path = db_path
        if server_key_hex is None:
            server_key_hex, _ = generate_key_pair()
        self._server_key_hex = server_key_hex
        self._server_public_key_hex: Optional[str] = None
        self._init_db()
        self._compute_server_public_key()

    def _compute_server_public_key(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        sk_bytes = bytes.fromhex(self._server_key_hex)
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(sk_bytes)
        public_key = private_key.public_key()
        self._server_public_key_hex = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    @property
    def server_public_key_hex(self) -> str:
        if self._server_public_key_hex is None:
            self._compute_server_public_key()
        assert self._server_public_key_hex is not None
        return self._server_public_key_hex

    @contextmanager
    def _db(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _init_db(self):
        with self._db() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS log_entries (
                    log_index INTEGER PRIMARY KEY,
                    object_hash TEXT NOT NULL,
                    object_type TEXT NOT NULL,
                    object_data TEXT NOT NULL,
                    timestamp REAL NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_log_object_hash ON log_entries(object_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_log_object_type ON log_entries(object_type)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_log_timestamp ON log_entries(timestamp)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS signed_tree_heads (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    tree_size INTEGER NOT NULL,
                    timestamp REAL NOT NULL,
                    root_hash TEXT NOT NULL,
                    signature TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS identities (
                    identity_id TEXT PRIMARY KEY,
                    public_key TEXT NOT NULL,
                    identity_type TEXT NOT NULL,
                    issuer TEXT,
                    created_at REAL NOT NULL,
                    expires_at REAL
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS manifests (
                    asset_id TEXT PRIMARY KEY,
                    content_hash TEXT NOT NULL,
                    media_type TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    creator_id TEXT NOT NULL,
                    parent_asset_ids TEXT,
                    metadata_hash TEXT
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_manifest_content_hash ON manifests(content_hash)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_manifest_creator ON manifests(creator_id)
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS assertions (
                    assertion_id TEXT PRIMARY KEY,
                    asset_id TEXT NOT NULL,
                    signer_id TEXT NOT NULL,
                    assertion_type TEXT NOT NULL,
                    payload TEXT NOT NULL,
                    created_at REAL NOT NULL,
                    signature TEXT NOT NULL
                )
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_assertion_asset ON assertions(asset_id)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_assertion_signer ON assertions(signer_id)
            """)
            conn.execute("""
                CREATE INDEX IF NOT EXISTS idx_assertion_type ON assertions(assertion_type)
            """)

    def _get_leaf_hashes(self) -> List[str]:
        with self._db() as conn:
            rows = conn.execute("SELECT object_hash FROM log_entries ORDER BY log_index").fetchall()
            return [r["object_hash"] for r in rows]

    def _compute_root_hash(self) -> str:
        leaves = self._get_leaf_hashes()
        if not leaves:
            return hashlib.sha256(b"").hexdigest()
        tree = MerkleTree(leaves)
        return tree.root()

    def _sign_tree_head(self, tree_size: int, timestamp: float, root_hash: str) -> str:
        message = f"tree-head:{tree_size}:{timestamp}:{root_hash}"
        return sign(self._server_key_hex, message.encode())

    def get_sth(self) -> SignedTreeHead:
        with self._db() as conn:
            row = conn.execute(
                "SELECT * FROM signed_tree_heads ORDER BY id DESC LIMIT 1"
            ).fetchone()
            if row:
                return SignedTreeHead(
                    tree_size=row["tree_size"],
                    timestamp=row["timestamp"],
                    root_hash=row["root_hash"],
                    signature=row["signature"],
                )
        tree_size = conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0]
        root_hash = self._compute_root_hash()
        timestamp = time.time()
        sig = self._sign_tree_head(tree_size, timestamp, root_hash)
        sql = (
            "INSERT INTO signed_tree_heads (tree_size, timestamp, root_hash, signature) "
            "VALUES (?, ?, ?, ?)"
        )
        conn.execute(sql, (tree_size, timestamp, root_hash, sig))
        return SignedTreeHead(tree_size, timestamp, root_hash, sig)

    def submit(self, obj: Any, obj_type: str) -> Dict[str, Any]:
        obj_data = json.dumps(obj, sort_keys=True, default=str)
        obj_hash = hashlib.sha256(obj_data.encode()).hexdigest()
        timestamp = time.time()

        with self._db() as conn:
            index = conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0]
            sql = (
                "INSERT INTO log_entries (log_index, object_hash, object_type, "
                "object_data, timestamp) VALUES (?, ?, ?, ?, ?)"
            )
            conn.execute(sql, (index, obj_hash, obj_type, obj_data, timestamp))

            leaves = self._get_leaf_hashes()
            tree = MerkleTree(leaves)
            proof = tree.inclusion_proof(index)

            new_sth = self.get_sth()

        logger.info("Log entry %d: %s hash=%s", index, obj_type, obj_hash[:16])
        return {
            "log_index": index,
            "object_hash": obj_hash,
            "object_type": obj_type,
            "inclusion_proof": proof,
            "signed_tree_head": new_sth.to_dict(),
        }

    def get_entry(self, index: int) -> Optional[Dict[str, Any]]:
        with self._db() as conn:
            row = conn.execute("SELECT * FROM log_entries WHERE log_index = ?", (index,)).fetchone()
            if not row:
                return None
            leaves = self._get_leaf_hashes()
            tree = MerkleTree(leaves)
            proof = tree.inclusion_proof(index)
            return {
                "log_index": row["log_index"],
                "object_hash": row["object_hash"],
                "object_type": row["object_type"],
                "object_data": json.loads(row["object_data"]),
                "timestamp": row["timestamp"],
                "inclusion_proof": proof,
            }

    def verify_entry(self, index: int) -> bool:
        entry = self.get_entry(index)
        if not entry or not entry["inclusion_proof"]:
            return False
        return verify_inclusion(entry["object_hash"], entry["inclusion_proof"])

    def get_sth_history(self, limit: int = 10) -> List[Dict[str, Any]]:
        with self._db() as conn:
            rows = conn.execute(
                "SELECT * FROM signed_tree_heads ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
            return [dict(r) for r in rows]

    def query_entries(
        self,
        object_type: Optional[str] = None,
        start_index: Optional[int] = None,
        end_index: Optional[int] = None,
        limit: int = 100,
    ) -> List[Dict[str, Any]]:
        conditions = []
        params: List[Any] = []
        if object_type:
            conditions.append("object_type = ?")
            params.append(object_type)
        if start_index is not None:
            conditions.append("log_index >= ?")
            params.append(start_index)
        if end_index is not None:
            conditions.append("log_index <= ?")
            params.append(end_index)
        where = " AND ".join(conditions) if conditions else "1=1"
        params.append(limit)
        with self._db() as conn:
            rows = conn.execute(
                f"SELECT * FROM log_entries WHERE {where} ORDER BY log_index LIMIT ?",
                params,
            ).fetchall()
            return [dict(r) for r in rows]

    def register_identity(self, identity: Dict[str, Any]) -> Dict[str, Any]:
        with self._db() as conn:
            conn.execute(
                """INSERT OR REPLACE INTO identities
                   (identity_id, public_key, identity_type, issuer, created_at, expires_at)
                   VALUES (?, ?, ?, ?, ?, ?)""",
                (
                    identity["id"],
                    identity["public_key"],
                    identity["type"],
                    identity.get("issuer"),
                    identity.get("created_at", time.time()),
                    identity.get("expires_at"),
                ),
            )
        return self.submit(identity, "identity")

    def register_manifest(self, manifest: Dict[str, Any]) -> Dict[str, Any]:
        with self._db() as conn:
            sql = """INSERT OR REPLACE INTO manifests
                   (asset_id, content_hash, media_type, created_at, creator_id,
                    parent_asset_ids, metadata_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?)"""
            conn.execute(
                sql,
                (
                    manifest["asset_id"],
                    manifest["content_hash"],
                    manifest["media_type"],
                    manifest.get("created_at", time.time()),
                    manifest["creator_id"],
                    json.dumps(manifest.get("parent_asset_ids")),
                    manifest.get("metadata_hash"),
                ),
            )
        return self.submit(manifest, "manifest")

    def register_assertion(self, assertion: Dict[str, Any]) -> Dict[str, Any]:
        with self._db() as conn:
            sql = """INSERT OR REPLACE INTO assertions
                   (assertion_id, asset_id, signer_id, assertion_type, payload,
                    created_at, signature)
                   VALUES (?, ?, ?, ?, ?, ?, ?)"""
            conn.execute(
                sql,
                (
                    assertion["assertion_id"],
                    assertion["asset_id"],
                    assertion["signer_id"],
                    assertion["assertion_type"],
                    json.dumps(assertion["payload"]),
                    assertion.get("created_at", time.time()),
                    assertion["signature"],
                ),
            )
        return self.submit(assertion, "assertion")

    def submit_batch(self, items: List[Tuple[Any, str]]) -> List[Dict[str, Any]]:
        """Submit multiple objects in a single transaction."""
        results = []
        with self._db() as conn:
            for obj, obj_type in items:
                obj_data = json.dumps(obj, sort_keys=True, default=str)
                obj_hash = hashlib.sha256(obj_data.encode()).hexdigest()
                timestamp = time.time()
                index = conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0]
                sql = (
                    "INSERT INTO log_entries (log_index, object_hash, object_type, "
                    "object_data, timestamp) VALUES (?, ?, ?, ?, ?)"
                )
                conn.execute(sql, (index, obj_hash, obj_type, obj_data, timestamp))
                results.append(
                    {"log_index": index, "object_hash": obj_hash, "object_type": obj_type}
                )

            leaves = self._get_leaf_hashes()
            tree = MerkleTree(leaves)
            for r in results:
                r["inclusion_proof"] = tree.inclusion_proof(r["log_index"])

            new_sth = self.get_sth()
            for r in results:
                r["signed_tree_head"] = new_sth.to_dict()

        logger.info("Batch submitted: %d entries", len(results))
        return results

    def get_identity(self, identity_id: str) -> Optional[Dict[str, Any]]:
        with self._db() as conn:
            row = conn.execute(
                "SELECT * FROM identities WHERE identity_id = ?", (identity_id,)
            ).fetchone()
            return dict(row) if row else None

    def get_manifest(self, asset_id: str) -> Optional[Dict[str, Any]]:
        with self._db() as conn:
            row = conn.execute("SELECT * FROM manifests WHERE asset_id = ?", (asset_id,)).fetchone()
            if not row:
                return None
            d = dict(row)
            if d["parent_asset_ids"]:
                d["parent_asset_ids"] = json.loads(d["parent_asset_ids"])
            return d

    def get_assertions_for_asset(self, asset_id: str) -> List[Dict[str, Any]]:
        with self._db() as conn:
            rows = conn.execute(
                "SELECT * FROM assertions WHERE asset_id = ? ORDER BY created_at",
                (asset_id,),
            ).fetchall()
            results = []
            for r in rows:
                d = dict(r)
                d["payload"] = json.loads(d["payload"])
                results.append(d)
            return results

    def get_size(self) -> int:
        with self._db() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM log_entries").fetchone()[0])
