"""Core verification logic for PRC provenance bundles."""

import logging
from collections import deque
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple

from .models import AssertionType
from .models import IdentityDocument, AssetManifest, Assertion, TransparencyRecord
from .crypto import canonical_hash, verify
from .log import TransparencyLog, verify_inclusion

logger = logging.getLogger(__name__)

_ORIGIN_TYPES = frozenset(
    {
        AssertionType.CREATED.value,
        AssertionType.CAPTURED_BY_DEVICE.value,
        AssertionType.GENERATED_BY_MODEL.value,
    }
)


class ProvenanceBundle:
    """A collection of PRC objects for an asset and its history."""

    def __init__(self):
        self.identities: Dict[str, IdentityDocument] = {}
        self.manifests: Dict[str, AssetManifest] = {}
        self.assertions: Dict[str, List[Assertion]] = {}
        self.log: TransparencyLog = TransparencyLog()

    def add_identity(self, identity: IdentityDocument):
        self.identities[identity.id] = identity

    def add_manifest(self, manifest: AssetManifest):
        self.manifests[manifest.asset_id] = manifest

    def add_assertion(self, assertion: Assertion):
        if assertion.asset_id not in self.assertions:
            self.assertions[assertion.asset_id] = []
        self.assertions[assertion.asset_id].append(assertion)

    def add_log_entry(self, entry: TransparencyRecord):
        self.log.entries.append(entry)
        self.log.add_leaf_hash(entry.object_hash)


class VerificationResult:
    """Result of a provenance verification."""

    def __init__(
        self,
        verified: bool,
        message: str,
        origin: str = "Unknown",
        edited: int = 0,
        chain_completeness: str = "Broken",
        first_logged: Optional[datetime] = None,
        total_assertions: int = 0,
        verified_assertions: int = 0,
        claims: Optional[List[str]] = None,
        warnings: Optional[List[str]] = None,
    ):
        self.verified = verified
        self.message = message
        self.origin = origin
        self.edited = edited
        self.chain_completeness = chain_completeness
        self.first_logged = first_logged
        self.total_assertions = total_assertions
        self.verified_assertions = verified_assertions
        self.claims = claims or []
        self.warnings = warnings or []

    def __str__(self):
        lines = [
            f"Provenance verified: {self.verified}",
            f"Created by: {self.origin}",
            f"Edited: {self.edited} times",
            f"Chain completeness: {self.chain_completeness}",
        ]
        if self.first_logged:
            lines.append(f"First logged: {self.first_logged.isoformat()}")
        if self.claims:
            lines.append(f"Claims: {', '.join(self.claims)}")
        if self.warnings:
            lines.append(f"Warnings: {'; '.join(self.warnings)}")
        if self.total_assertions != self.verified_assertions:
            lines.append(f"Assertions: {self.verified_assertions}/{self.total_assertions} verified")
        if self.message:
            lines.append(f"Note: {self.message}")
        return "\n".join(lines)


def _walk_dag(root_asset_id: str, bundle: ProvenanceBundle) -> Tuple[List[str], List[str]]:
    """Walk the asset DAG via BFS. Returns (visited_order, missing_asset_ids)."""
    visited: Set[str] = set()
    order: List[str] = []
    missing: List[str] = []
    queue = deque([root_asset_id])
    while queue:
        asset_id = queue.popleft()
        if asset_id in visited:
            continue
        visited.add(asset_id)
        order.append(asset_id)
        manifest = bundle.manifests.get(asset_id)
        if not manifest:
            missing.append(asset_id)
            continue
        parent_ids = manifest.parent_asset_ids or []
        for pid in parent_ids:
            if pid not in visited:
                queue.append(pid)
    return order, missing


def _check_temporal_ordering(
    assertions: List[Assertion],
    manifests: Dict[str, AssetManifest],
    identities: Dict[str, IdentityDocument],
) -> List[str]:
    """Check that assertion timestamps are not before their parent asset creation. Returns warnings."""
    warnings: List[str] = []
    for assertion in assertions:
        manifest = manifests.get(assertion.asset_id)
        if manifest and assertion.created_at < manifest.created_at:
            warnings.append(
                f"Assertion {assertion.assertion_id} predates asset {assertion.asset_id} creation"
            )
        signer = identities.get(assertion.signer_id)
        if signer and signer.is_expired(assertion.created_at):
            warnings.append(
                f"Signer {assertion.signer_id} was expired at assertion time {assertion.created_at.isoformat()}"
            )
    return warnings


def verify_provenance(
    content: bytes,
    bundle: ProvenanceBundle,
    target_asset_id: Optional[str] = None,
) -> VerificationResult:
    """
    Verify the provenance of content against a bundle.

    1. Hash the content and find matching AssetManifest.
    2. Walk the full asset DAG collecting all assertions.
    3. Verify every signature and identity chain.
    4. Check temporal ordering and identity expiration.
    5. Verify log inclusion proofs.
    6. Report origin, edit count, chain completeness.
    """
    content_hash = canonical_hash(content)

    manifest = None
    if target_asset_id:
        manifest = bundle.manifests.get(target_asset_id)
    else:
        for m in bundle.manifests.values():
            if m.content_hash == content_hash:
                manifest = m
                break

    if not manifest:
        return VerificationResult(False, "No matching AssetManifest found for content.")

    if manifest.content_hash != content_hash:
        return VerificationResult(
            False,
            f"Content hash mismatch. Expected {manifest.content_hash}, got {content_hash}",
        )

    visited_assets, missing_assets = _walk_dag(manifest.asset_id, bundle)

    all_assertions: List[Assertion] = []
    for aid in visited_assets:
        all_assertions.extend(bundle.assertions.get(aid, []))

    origin_identity = "Unknown"
    edit_count = 0
    claims: List[str] = []
    sig_failures: List[str] = []
    missing_identities: List[str] = []
    verified_count = 0

    for assertion in all_assertions:
        signer = bundle.identities.get(assertion.signer_id)
        if not signer:
            missing_identities.append(assertion.signer_id)
            continue

        if not verify(signer.public_key, assertion.signable_dict(), assertion.signature):
            sig_failures.append(assertion.assertion_id)
            continue

        verified_count += 1

        if assertion.assertion_type in _ORIGIN_TYPES:
            origin_identity = f"{signer.type.value}: {signer.id}"
            claims.append(f"{assertion.assertion_type} by {signer.id}")
        elif assertion.assertion_type == AssertionType.EDITED.value:
            edit_count += 1
            claims.append(f"edited by {assertion.signer_id}")
        elif assertion.assertion_type == AssertionType.PUBLISHED.value:
            claims.append(f"published by {assertion.signer_id}")
        elif assertion.assertion_type == AssertionType.TRANSCODED.value:
            claims.append(f"transcoded by {assertion.signer_id}")
        elif assertion.assertion_type == AssertionType.REVIEWED.value:
            claims.append(f"reviewed by {assertion.signer_id}")
        else:
            claims.append(f"{assertion.assertion_type} by {assertion.signer_id}")

    temporal_warnings = _check_temporal_ordering(
        all_assertions, bundle.manifests, bundle.identities
    )

    log_verified = bundle.log.verify_all() if bundle.log.entries else True
    first_logged = None
    if bundle.log.entries:
        timestamps = [e.timestamp for e in bundle.log.entries if e.timestamp]
        if timestamps:
            first_logged = min(timestamps)

    total = len(all_assertions)
    has_sig_failure = len(sig_failures) > 0
    has_missing_manifest = len(missing_assets) > 0
    has_missing_identity = len(missing_identities) > 0
    has_root = any(
        not bundle.manifests[aid].parent_asset_ids
        for aid in visited_assets
        if aid in bundle.manifests
    )

    warnings: List[str] = []
    warnings.extend(temporal_warnings)

    if has_sig_failure:
        chain_status = "Broken"
        return VerificationResult(
            verified=False,
            message=f"Invalid signatures: {', '.join(sig_failures)}",
            origin=origin_identity,
            edited=edit_count,
            chain_completeness=chain_status,
            first_logged=first_logged,
            total_assertions=total,
            verified_assertions=verified_count,
            claims=claims,
            warnings=warnings,
        )

    if has_missing_manifest or has_missing_identity or not has_root or not log_verified:
        chain_status = "Partial"
        reasons = []
        if has_missing_manifest:
            reasons.append(f"missing manifests: {', '.join(missing_assets)}")
        if has_missing_identity:
            reasons.append(f"missing identities: {', '.join(missing_identities)}")
        if not has_root:
            reasons.append("no root asset found (all assets have parents)")
        if not log_verified:
            reasons.append("log inclusion proofs invalid")
        warnings.insert(0, "; ".join(reasons))
        return VerificationResult(
            verified=True,
            message="; ".join(reasons),
            origin=origin_identity,
            edited=edit_count,
            chain_completeness=chain_status,
            first_logged=first_logged,
            total_assertions=total,
            verified_assertions=verified_count,
            claims=claims,
            warnings=warnings,
        )

    if warnings:
        chain_status = "Full"
        return VerificationResult(
            verified=True,
            message="All signatures, hashes, and log proofs verified.",
            origin=origin_identity,
            edited=edit_count,
            chain_completeness=chain_status,
            first_logged=first_logged,
            total_assertions=total,
            verified_assertions=verified_count,
            claims=claims,
            warnings=warnings,
        )

    chain_status = "Full"
    return VerificationResult(
        verified=True,
        message="All signatures, hashes, and log proofs verified.",
        origin=origin_identity,
        edited=edit_count,
        chain_completeness=chain_status,
        first_logged=first_logged,
        total_assertions=total,
        verified_assertions=verified_count,
        claims=claims,
    )
