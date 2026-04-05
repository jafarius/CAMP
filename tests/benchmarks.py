"""Benchmarks for PRC operations at scale."""

import time
import tempfile
import os
from pathlib import Path

from prc.crypto import canonical_hash, sign, verify, generate_key_pair, stream_hash
from prc.models import IdentityDocument, IdentityType, AssetManifest, Assertion
from prc.protocol import ProvenanceBundle, verify_provenance
from prc.log import TransparencyLog, MerkleTree
from prc.media_type import detect_media_type


def _make_bundle():
    return ProvenanceBundle()


def _make_identity(sk_pk=None, id_str=None, type=IdentityType.PERSON):
    if sk_pk is None:
        sk, pk = generate_key_pair()
    else:
        sk, pk = sk_pk
    identity = IdentityDocument(
        id=id_str or f"id_{pk[:8]}",
        public_key=pk,
        type=type,
        created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
    )
    return sk, pk, identity


def benchmark(name, fn, iterations=1):
    start = time.perf_counter()
    for _ in range(iterations):
        fn()
    elapsed = time.perf_counter() - start
    avg = elapsed / iterations
    print(f"{name}: {avg * 1000:.2f}ms ({iterations} iterations)")
    return avg


def bench_hash_small():
    data = b"hello world" * 100
    canonical_hash(data)


def bench_hash_1mb():
    data = b"x" * (1024 * 1024)
    canonical_hash(data)


def bench_hash_100mb():
    data = b"x" * (100 * 1024 * 1024)
    canonical_hash(data)


def bench_stream_hash_100mb():
    with tempfile.NamedTemporaryFile(delete=False) as f:
        f.write(b"x" * (100 * 1024 * 1024))
        f.flush()
        path = f.name
    try:
        stream_hash(path)
    finally:
        os.unlink(path)


def bench_sign():
    sk, _ = generate_key_pair()
    data = {"test": "data", "nested": {"key": "value"}}
    sign(sk, data)


def bench_verify():
    sk, pk = generate_key_pair()
    data = {"test": "data"}
    sig = sign(sk, data)
    verify(pk, data, sig)


def bench_key_gen():
    generate_key_pair()


def bench_merkle_tree_1000():
    leaves = [canonical_hash(f"leaf_{i}".encode()) for i in range(1000)]
    MerkleTree(leaves)


def bench_merkle_tree_10000():
    leaves = [canonical_hash(f"leaf_{i}".encode()) for i in range(10000)]
    MerkleTree(leaves)


def bench_log_submit_100():
    log = TransparencyLog()
    for i in range(100):
        log.submit({"data": i}, "test")


def bench_log_submit_1000():
    log = TransparencyLog()
    for i in range(1000):
        log.submit({"data": i}, "test")


def bench_verification_chain_10():
    chain_len = 10
    sk, pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
    bundle = _make_bundle()
    bundle.add_identity(identity)

    content = b"root"
    manifest = AssetManifest(
        asset_id="asset_0",
        content_hash=canonical_hash(content),
        media_type="application/octet-stream",
        created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        creator_id=identity.id,
    )
    bundle.add_manifest(manifest)
    assertion = Assertion(
        assertion_id="a0",
        asset_id="asset_0",
        signer_id=identity.id,
        assertion_type="created",
        payload={},
        created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        signature="",
    )
    assertion.signature = sign(sk, assertion.signable_dict())
    bundle.add_assertion(assertion)

    for i in range(1, chain_len):
        content = f"edit_{i}".encode()
        manifest = AssetManifest(
            asset_id=f"asset_{i}",
            content_hash=canonical_hash(content),
            media_type="application/octet-stream",
            created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            creator_id=identity.id,
            parent_asset_ids=[f"asset_{i - 1}"],
        )
        bundle.add_manifest(manifest)
        assertion = Assertion(
            assertion_id=f"a{i}",
            asset_id=f"asset_{i}",
            signer_id=identity.id,
            assertion_type="edited",
            payload={"op": "edit"},
            created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            signature="",
        )
        assertion.signature = sign(sk, assertion.signable_dict())
        bundle.add_assertion(assertion)

    verify_provenance(content, bundle)


def bench_verification_chain_100():
    chain_len = 100
    sk, pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
    bundle = _make_bundle()
    bundle.add_identity(identity)

    content = b"root"
    manifest = AssetManifest(
        asset_id="asset_0",
        content_hash=canonical_hash(content),
        media_type="application/octet-stream",
        created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        creator_id=identity.id,
    )
    bundle.add_manifest(manifest)
    assertion = Assertion(
        assertion_id="a0",
        asset_id="asset_0",
        signer_id=identity.id,
        assertion_type="created",
        payload={},
        created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
        signature="",
    )
    assertion.signature = sign(sk, assertion.signable_dict())
    bundle.add_assertion(assertion)

    for i in range(1, chain_len):
        content = f"edit_{i}".encode()
        manifest = AssetManifest(
            asset_id=f"asset_{i}",
            content_hash=canonical_hash(content),
            media_type="application/octet-stream",
            created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            creator_id=identity.id,
            parent_asset_ids=[f"asset_{i - 1}"],
        )
        bundle.add_manifest(manifest)
        assertion = Assertion(
            assertion_id=f"a{i}",
            asset_id=f"asset_{i}",
            signer_id=identity.id,
            assertion_type="edited",
            payload={"op": "edit"},
            created_at=__import__("datetime").datetime.now(__import__("datetime").timezone.utc),
            signature="",
        )
        assertion.signature = sign(sk, assertion.signable_dict())
        bundle.add_assertion(assertion)

    verify_provenance(content, bundle)


def bench_media_type_detection():
    samples = [
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 1000,
        b"\xff\xd8\xff" + b"\x00" * 1000,
        b"%PDF-1.4" + b"\x00" * 1000,
        b'{"key": "value"}',
        b"hello world",
        b"\x00" * 1000,
    ]
    for s in samples:
        detect_media_type(s)


def run_all():
    print("=" * 60)
    print("PRC Benchmarks")
    print("=" * 60)

    benchmark("Hash small (1KB)", bench_hash_small, 1000)
    benchmark("Hash 1MB", bench_hash_1mb, 10)
    benchmark("Hash 100MB", bench_hash_100mb, 3)
    benchmark("Stream hash 100MB", bench_stream_hash_100mb, 3)
    benchmark("Sign Ed25519", bench_sign, 100)
    benchmark("Verify Ed25519", bench_verify, 100)
    benchmark("Key generation", bench_key_gen, 100)
    benchmark("Merkle tree 1000 leaves", bench_merkle_tree_1000, 10)
    benchmark("Merkle tree 10000 leaves", bench_merkle_tree_10000, 3)
    benchmark("Log submit 100 entries", bench_log_submit_100, 5)
    benchmark("Log submit 1000 entries", bench_log_submit_1000, 3)
    benchmark("Verification chain 10", bench_verification_chain_10, 100)
    benchmark("Verification chain 100", bench_verification_chain_100, 10)
    benchmark("Media type detection (6 samples)", bench_media_type_detection, 1000)

    print("=" * 60)


if __name__ == "__main__":
    run_all()
