import os
import json
import pytest
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from prc.models import (
    IdentityDocument,
    IdentityType,
    AssetManifest,
    Assertion,
    AssertionType,
)
from prc.crypto import (
    generate_key_pair,
    canonical_hash,
    sign,
    verify,
    verify_strict,
    CryptoError,
    VerificationError,
)
from prc.protocol import ProvenanceBundle, verify_provenance
from prc.log import TransparencyLog, MerkleTree, verify_inclusion
from prc.bundle import bundle_to_json, bundle_from_json, save_bundle, load_bundle
from prc.cli import _read_private_key, _read_file_safe, MAX_FILE_SIZE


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
        created_at=datetime.now(timezone.utc),
    )
    return sk, pk, identity


def _make_manifest(asset_id, content, creator_id, parent_asset_ids=None):
    return AssetManifest(
        asset_id=asset_id,
        content_hash=canonical_hash(content),
        media_type="application/octet-stream",
        created_at=datetime.now(timezone.utc),
        creator_id=creator_id,
        parent_asset_ids=parent_asset_ids,
    )


def _make_assertion(assertion_id, asset_id, signer_id, assertion_type, payload, private_key):
    a = Assertion(
        assertion_id=assertion_id,
        asset_id=asset_id,
        signer_id=signer_id,
        assertion_type=assertion_type,
        payload=payload,
        created_at=datetime.now(timezone.utc),
        signature="",
    )
    a.signature = sign(private_key, a.signable_dict())
    return a


class TestCanonicalEncoding:
    def test_deterministic_datetime(self):
        dt = datetime(2025, 1, 15, 10, 30, 0, tzinfo=timezone.utc)
        id_sk, id_pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        identity.created_at = dt
        d = identity.canonical_dict()
        assert d["created_at"] == "2025-01-15T10:30:00.000000Z"

    def test_sorted_keys(self):
        dt = datetime.now(timezone.utc)
        id_sk, id_pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        identity.created_at = dt
        d = identity.canonical_dict()
        keys = list(d.keys())
        assert keys == sorted(keys)

    def test_enum_serialization(self):
        id_sk, id_pk, identity = _make_identity(id_str="test", type=IdentityType.DEVICE)
        d = identity.canonical_dict()
        assert d["type"] == "device"
        assert isinstance(d["type"], str)

    def test_none_excluded(self):
        id_sk, id_pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        d = identity.canonical_dict()
        assert "issuer" not in d
        assert "expires_at" not in d
        assert "signature" not in d

    def test_deterministic_across_calls(self):
        dt = datetime(2025, 6, 1, 12, 0, 0, tzinfo=timezone.utc)
        sk, pk, identity1 = _make_identity(id_str="test", type=IdentityType.PERSON)
        identity1.created_at = dt
        identity2 = IdentityDocument(
            id="test",
            public_key=pk,
            type=IdentityType.PERSON,
            created_at=dt,
        )
        assert identity1.canonical_dict() == identity2.canonical_dict()


class TestMerkleTree:
    def test_single_leaf(self):
        tree = MerkleTree(["aabbcc"])
        assert tree.root() is not None

    def test_multiple_leaves(self):
        leaves = ["aabbcc", "ddeeff", "112233"]
        tree = MerkleTree(leaves)
        assert tree.root() is not None

    def test_inclusion_proof_single(self):
        leaves = ["aabbcc", "ddeeff", "112233", "445566"]
        tree = MerkleTree(leaves)
        for i in range(len(leaves)):
            proof = tree.inclusion_proof(i)
            assert proof is not None
            assert verify_inclusion(leaves[i], proof)

    def test_inclusion_proof_invalid(self):
        leaves = ["aabbcc", "ddeeff"]
        tree = MerkleTree(leaves)
        proof = tree.inclusion_proof(0)
        assert not verify_inclusion("wronghash", proof)

    def test_empty_tree(self):
        tree = MerkleTree([])
        assert tree.root() is not None

    def test_odd_leaf_promotion_rfc6962(self):
        leaves = ["aabbcc", "ddeeff", "112233"]
        tree = MerkleTree(leaves)
        for i in range(len(leaves)):
            proof = tree.inclusion_proof(i)
            assert proof is not None
            assert verify_inclusion(leaves[i], proof)

    def test_root_deterministic(self):
        leaves = ["aabbcc", "ddeeff", "112233", "445566"]
        t1 = MerkleTree(leaves)
        t2 = MerkleTree(leaves)
        assert t1.root() == t2.root()


class TestTransparencyLog:
    def test_submit_and_verify(self):
        log = TransparencyLog()
        obj = {"test": "data"}
        entry = log.submit(obj, "test")
        assert entry.log_index == 0
        assert log.verify_entry(0)

    def test_multiple_entries(self):
        log = TransparencyLog()
        log.submit({"a": 1}, "manifest")
        log.submit({"b": 2}, "assertion")
        log.submit({"c": 3}, "identity")
        assert log.verify_all()
        assert len(log.entries) == 3

    def test_root_hash_changes(self):
        log = TransparencyLog()
        root1 = log.root_hash()
        log.submit({"a": 1}, "manifest")
        root2 = log.root_hash()
        log.submit({"b": 2}, "manifest")
        root3 = log.root_hash()
        assert root1 != root2
        assert root2 != root3

    def test_serialization_roundtrip(self):
        log = TransparencyLog()
        log.submit({"a": 1}, "manifest")
        log.submit({"b": 2}, "assertion")
        data = log.to_dict()
        log2 = TransparencyLog.from_dict(data)
        assert len(log2.entries) == 2
        assert log2.verify_all()

    def test_add_leaf_hash(self):
        log = TransparencyLog()
        log.add_leaf_hash("aabbcc")
        log.add_leaf_hash("ddeeff")
        assert len(log._leaf_hashes) == 2
        assert log.root_hash() is not None


class TestCrypto:
    def test_sign_and_verify(self):
        sk, pk = generate_key_pair()
        data = {"test": "data"}
        sig = sign(sk, data)
        assert verify(pk, data, sig)

    def test_verify_invalid_signature(self):
        sk, pk = generate_key_pair()
        _, pk2 = generate_key_pair()
        data = {"test": "data"}
        sig = sign(sk, data)
        assert not verify(pk2, data, sig)

    def test_verify_tampered_data(self):
        sk, pk = generate_key_pair()
        data = {"test": "data"}
        sig = sign(sk, data)
        tampered = {"test": "tampered"}
        assert not verify(pk, tampered, sig)

    def test_verify_invalid_hex(self):
        assert not verify("not_hex", {"a": 1}, "aabb")
        assert not verify("aabbcc", {"a": 1}, "not_hex")

    def test_verify_strict_valid(self):
        sk, pk = generate_key_pair()
        data = {"test": "data"}
        sig = sign(sk, data)
        verify_strict(pk, data, sig)

    def test_verify_strict_invalid(self):
        sk, pk = generate_key_pair()
        _, pk2 = generate_key_pair()
        data = {"test": "data"}
        sig = sign(sk, data)
        with pytest.raises(VerificationError):
            verify_strict(pk2, data, sig)

    def test_sign_invalid_key(self):
        with pytest.raises(CryptoError):
            sign("not_hex", {"a": 1})


class TestIdentityExpiration:
    def test_expired_identity(self):
        sk, pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        identity.expires_at = datetime(2025, 1, 1, tzinfo=timezone.utc)
        assert identity.is_expired()
        assert identity.is_expired(datetime(2025, 6, 1, tzinfo=timezone.utc))

    def test_non_expired_identity(self):
        sk, pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        identity.expires_at = datetime(2030, 1, 1, tzinfo=timezone.utc)
        assert not identity.is_expired()

    def test_no_expiry(self):
        sk, pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        assert not identity.is_expired()

    def test_expired_identity_in_verification(self):
        sk, pk, identity = _make_identity(id_str="device:cam", type=IdentityType.DEVICE)
        identity.expires_at = datetime(2020, 1, 1, tzinfo=timezone.utc)

        bundle = _make_bundle()
        bundle.add_identity(identity)

        content = b"test data"
        manifest = _make_manifest("asset_a", content, identity.id)
        bundle.add_manifest(manifest)

        assertion = _make_assertion("a1", "asset_a", identity.id, "captured_by_device", {}, sk)
        assertion.created_at = datetime.now(timezone.utc)
        assertion.signature = sign(sk, assertion.signable_dict())
        bundle.add_assertion(assertion)

        result = verify_provenance(content, bundle)
        assert result.verified
        assert len(result.warnings) > 0
        assert any("expired" in w.lower() for w in result.warnings)


class TestAssertionTypeValidation:
    def test_valid_assertion_type(self):
        a = Assertion(
            assertion_id="a1",
            asset_id="asset_1",
            signer_id="signer",
            assertion_type="created",
            payload={},
            created_at=datetime.now(timezone.utc),
            signature="aabb",
        )
        assert a.assertion_type == "created"

    def test_invalid_assertion_type(self):
        with pytest.raises(ValueError, match="Unknown assertion_type"):
            Assertion(
                assertion_id="a1",
                asset_id="asset_1",
                signer_id="signer",
                assertion_type="nonexistent_type",
                payload={},
                created_at=datetime.now(timezone.utc),
                signature="aabb",
            )

    def test_all_standard_types_valid(self):
        for at in AssertionType:
            Assertion(
                assertion_id=f"a_{at.value}",
                asset_id="asset_1",
                signer_id="signer",
                assertion_type=at.value,
                payload={},
                created_at=datetime.now(timezone.utc),
                signature="aabb",
            )


class TestFullProvenanceChain:
    def test_original_capture(self):
        cam_sk, cam_pk, cam_id = _make_identity(id_str="device:cam_123", type=IdentityType.DEVICE)
        bundle = _make_bundle()
        bundle.add_identity(cam_id)

        content = b"original raw image data"
        manifest = _make_manifest("asset_a", content, cam_id.id)
        bundle.add_manifest(manifest)

        assertion = _make_assertion(
            "assertion_1",
            manifest.asset_id,
            cam_id.id,
            "captured_by_device",
            {"device_id": "cam_123"},
            cam_sk,
        )
        bundle.add_assertion(assertion)

        bundle.log.submit(manifest, "manifest")
        bundle.log.submit(assertion, "assertion")

        result = verify_provenance(content, bundle)
        assert result.verified
        assert "device" in result.origin
        assert result.edited == 0
        assert result.chain_completeness == "Full"

    def test_edit_chain(self):
        cam_sk, cam_pk, cam_id = _make_identity(id_str="device:cam_123", type=IdentityType.DEVICE)
        tool_sk, tool_pk, tool_id = _make_identity(
            id_str="editor:tool_9", type=IdentityType.SOFTWARE
        )
        news_sk, news_pk, news_id = _make_identity(id_str="org:newsroom_7", type=IdentityType.ORG)

        bundle = _make_bundle()
        bundle.add_identity(cam_id)
        bundle.add_identity(tool_id)
        bundle.add_identity(news_id)

        content_a = b"original raw image data"
        manifest_a = _make_manifest("asset_a", content_a, cam_id.id)
        bundle.add_manifest(manifest_a)
        assertion_a = _make_assertion(
            "a1",
            "asset_a",
            cam_id.id,
            "captured_by_device",
            {"device_id": "cam_123"},
            cam_sk,
        )
        bundle.add_assertion(assertion_a)

        content_b = b"cropped image data"
        manifest_b = _make_manifest("asset_b", content_b, tool_id.id, parent_asset_ids=["asset_a"])
        bundle.add_manifest(manifest_b)
        assertion_b_edit = _make_assertion(
            "a2",
            "asset_b",
            tool_id.id,
            "edited",
            {"op": "crop", "source": "asset_a"},
            tool_sk,
        )
        bundle.add_assertion(assertion_b_edit)

        assertion_b_pub = _make_assertion(
            "a3", "asset_b", news_id.id, "published", {"platform": "news.com"}, news_sk
        )
        bundle.add_assertion(assertion_b_pub)

        bundle.log.submit(manifest_a, "manifest")
        bundle.log.submit(assertion_a, "assertion")
        bundle.log.submit(manifest_b, "manifest")
        bundle.log.submit(assertion_b_edit, "assertion")
        bundle.log.submit(assertion_b_pub, "assertion")

        result = verify_provenance(content_b, bundle)
        assert result.verified
        assert result.origin == "device: device:cam_123"
        assert result.edited == 1
        assert result.chain_completeness == "Full"
        assert result.first_logged is not None

    def test_composite_multi_parent(self):
        a_sk, a_pk, a_id = _make_identity(id_str="person:alice", type=IdentityType.PERSON)
        b_sk, b_pk, b_id = _make_identity(id_str="person:bob", type=IdentityType.PERSON)

        bundle = _make_bundle()
        bundle.add_identity(a_id)
        bundle.add_identity(b_id)

        content_a = b"alice text"
        content_b = b"bob text"
        manifest_a = _make_manifest("asset_a", content_a, a_id.id)
        manifest_b = _make_manifest("asset_b", content_b, b_id.id)
        bundle.add_manifest(manifest_a)
        bundle.add_manifest(manifest_b)

        assertion_a = _make_assertion("a1", "asset_a", a_id.id, "created", {}, a_sk)
        assertion_b = _make_assertion("a2", "asset_b", b_id.id, "created", {}, b_sk)
        bundle.add_assertion(assertion_a)
        bundle.add_assertion(assertion_b)

        content_c = b"alice text + bob text"
        manifest_c = _make_manifest(
            "asset_c", content_c, a_id.id, parent_asset_ids=["asset_a", "asset_b"]
        )
        bundle.add_manifest(manifest_c)
        assertion_c = _make_assertion(
            "a3",
            "asset_c",
            a_id.id,
            "edited",
            {"op": "composite", "sources": ["asset_a", "asset_b"]},
            a_sk,
        )
        bundle.add_assertion(assertion_c)

        result = verify_provenance(content_c, bundle)
        assert result.verified
        assert result.edited == 1
        assert result.chain_completeness == "Full"

    def test_tampered_content(self):
        cam_sk, cam_pk, cam_id = _make_identity(id_str="device:cam_123", type=IdentityType.DEVICE)
        bundle = _make_bundle()
        bundle.add_identity(cam_id)

        original_content = b"original data"
        manifest = _make_manifest("asset_a", original_content, cam_id.id)
        bundle.add_manifest(manifest)
        assertion = _make_assertion("a1", "asset_a", cam_id.id, "captured_by_device", {}, cam_sk)
        bundle.add_assertion(assertion)

        tampered_content = b"tampered data"
        result = verify_provenance(tampered_content, bundle)
        assert not result.verified
        assert result.chain_completeness == "Broken"

    def test_invalid_signature(self):
        cam_sk, cam_pk, cam_id = _make_identity(id_str="device:cam_123", type=IdentityType.DEVICE)
        bundle = _make_bundle()
        bundle.add_identity(cam_id)

        content = b"original data"
        manifest = _make_manifest("asset_a", content, cam_id.id)
        bundle.add_manifest(manifest)

        assertion = Assertion(
            assertion_id="a1",
            asset_id="asset_a",
            signer_id=cam_id.id,
            assertion_type="captured_by_device",
            payload={},
            created_at=datetime.now(timezone.utc),
            signature="deadbeef" * 8,
        )
        bundle.add_assertion(assertion)

        result = verify_provenance(content, bundle)
        assert not result.verified
        assert result.chain_completeness == "Broken"

    def test_missing_parent_manifest(self):
        cam_sk, cam_pk, cam_id = _make_identity(id_str="device:cam_123", type=IdentityType.DEVICE)
        bundle = _make_bundle()
        bundle.add_identity(cam_id)

        content = b"child data"
        manifest = _make_manifest(
            "asset_child", content, cam_id.id, parent_asset_ids=["asset_missing_parent"]
        )
        bundle.add_manifest(manifest)
        assertion = _make_assertion(
            "a1", "asset_child", cam_id.id, "edited", {"op": "crop"}, cam_sk
        )
        bundle.add_assertion(assertion)

        result = verify_provenance(content, bundle)
        assert result.verified
        assert result.chain_completeness == "Partial"
        assert "missing manifests" in result.message

    def test_missing_signer_identity(self):
        bundle = _make_bundle()

        content = b"orphan data"
        manifest = _make_manifest("asset_orphan", content, "unknown_signer")
        bundle.add_manifest(manifest)

        assertion = Assertion(
            assertion_id="a1",
            asset_id="asset_orphan",
            signer_id="unknown_signer",
            assertion_type="created",
            payload={},
            created_at=datetime.now(timezone.utc),
            signature="aabbcc",
        )
        bundle.add_assertion(assertion)

        result = verify_provenance(content, bundle)
        assert result.verified
        assert result.chain_completeness == "Partial"
        assert "missing identities" in result.message

    def test_no_assertions(self):
        bundle = _make_bundle()
        content = b"lonely data"
        manifest = _make_manifest("asset_lonely", content, "someone")
        bundle.add_manifest(manifest)

        result = verify_provenance(content, bundle)
        assert result.verified
        assert result.chain_completeness == "Full"
        assert result.origin == "Unknown"

    def test_no_matching_manifest(self):
        bundle = _make_bundle()
        result = verify_provenance(b"unknown data", bundle)
        assert not result.verified

    def test_temporal_ordering_warning(self):
        sk, pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        bundle = _make_bundle()
        bundle.add_identity(identity)

        content = b"test"
        now = datetime.now(timezone.utc)
        manifest = AssetManifest(
            asset_id="asset_t",
            content_hash=canonical_hash(content),
            media_type="application/octet-stream",
            created_at=now,
            creator_id=identity.id,
        )
        bundle.add_manifest(manifest)

        assertion = _make_assertion("a1", "asset_t", identity.id, "created", {}, sk)
        assertion.created_at = now - timedelta(hours=1)
        assertion.signature = sign(sk, assertion.signable_dict())
        bundle.add_assertion(assertion)

        result = verify_provenance(content, bundle)
        assert result.verified
        assert any("predates" in w.lower() for w in result.warnings)


class TestBundleSerialization:
    def test_roundtrip(self):
        cam_sk, cam_pk, cam_id = _make_identity(id_str="device:cam_123", type=IdentityType.DEVICE)
        bundle = _make_bundle()
        bundle.add_identity(cam_id)

        content = b"test data"
        manifest = _make_manifest("asset_t", content, cam_id.id)
        bundle.add_manifest(manifest)
        assertion = _make_assertion("a1", "asset_t", cam_id.id, "captured_by_device", {}, cam_sk)
        bundle.add_assertion(assertion)
        bundle.log.submit(manifest, "manifest")
        bundle.log.submit(assertion, "assertion")

        json_str = bundle_to_json(bundle)
        bundle2 = bundle_from_json(json_str)

        assert len(bundle2.identities) == 1
        assert len(bundle2.manifests) == 1
        assert len(bundle2.assertions) == 1
        assert len(bundle2.log.entries) == 2
        assert bundle2.log.verify_all()

    def test_file_roundtrip(self):
        bundle = _make_bundle()
        sk, pk, identity = _make_identity(id_str="test", type=IdentityType.PERSON)
        bundle.add_identity(identity)

        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "bundle.json"
            save_bundle(bundle, path)
            bundle2 = load_bundle(path)
            assert len(bundle2.identities) == 1

    def test_empty_bundle(self):
        bundle = _make_bundle()
        json_str = bundle_to_json(bundle)
        bundle2 = bundle_from_json(json_str)
        assert len(bundle2.identities) == 0
        assert len(bundle2.manifests) == 0
        assert len(bundle2.assertions) == 0


class TestCLI:
    def test_read_private_key_from_env(self):
        with patch.dict(os.environ, {"PRC_PRIVATE_KEY": "aabbccdd" * 8}):
            assert _read_private_key("/nonexistent/path") == "aabbccdd" * 8

    def test_read_private_key_from_file(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            key_path = Path(tmpdir) / "key.hex"
            key_path.write_text("aabbccdd" * 8)
            assert _read_private_key(str(key_path)) == "aabbccdd" * 8

    def test_read_private_key_from_hex(self):
        hex_key = "aabbccdd" * 8
        assert _read_private_key(hex_key) == hex_key

    def test_read_private_key_invalid(self):
        with pytest.raises(ValueError):
            _read_private_key("/nonexistent/path")

    def test_read_file_safe_small(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "small.txt"
            f.write_text("hello")
            data = _read_file_safe(f)
            assert data == b"hello"

    def test_read_file_safe_too_large(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            f = Path(tmpdir) / "big.txt"
            with open(f, "wb") as fh:
                fh.write(b"x" * (MAX_FILE_SIZE + 1))
            with pytest.raises(ValueError, match="File too large"):
                _read_file_safe(f)


class TestProvenanceBundle:
    def test_add_log_entry_encapsulation(self):
        bundle = _make_bundle()
        entry = bundle.log.submit({"test": "data"}, "test")
        assert len(bundle.log.entries) == 1
        assert bundle.log.verify_entry(0)

    def test_verification_result_str(self):
        from prc.protocol import VerificationResult

        r = VerificationResult(
            verified=True,
            message="ok",
            origin="device:cam_1",
            edited=2,
            chain_completeness="Full",
            first_logged=datetime(2025, 1, 1, tzinfo=timezone.utc),
            total_assertions=5,
            verified_assertions=5,
            claims=["created by cam_1", "edited by tool_1"],
            warnings=["minor issue"],
        )
        s = str(r)
        assert "device:cam_1" in s
        assert "2 times" in s
        assert "Full" in s
        assert "2025-01-01" in s


class TestDeepChain:
    def test_three_level_chain(self):
        sk1, pk1, id1 = _make_identity(id_str="person:a", type=IdentityType.PERSON)
        sk2, pk2, id2 = _make_identity(id_str="person:b", type=IdentityType.PERSON)
        sk3, pk3, id3 = _make_identity(id_str="org:c", type=IdentityType.ORG)

        bundle = _make_bundle()
        bundle.add_identity(id1)
        bundle.add_identity(id2)
        bundle.add_identity(id3)

        c1 = b"original"
        m1 = _make_manifest("a1", c1, id1.id)
        bundle.add_manifest(m1)
        bundle.add_assertion(_make_assertion("s1", "a1", id1.id, "created", {}, sk1))

        c2 = b"edited once"
        m2 = _make_manifest("a2", c2, id2.id, parent_asset_ids=["a1"])
        bundle.add_manifest(m2)
        bundle.add_assertion(_make_assertion("s2", "a2", id2.id, "edited", {"op": "crop"}, sk2))

        c3 = b"edited twice"
        m3 = _make_manifest("a3", c3, id3.id, parent_asset_ids=["a2"])
        bundle.add_manifest(m3)
        bundle.add_assertion(_make_assertion("s3", "a3", id3.id, "edited", {"op": "filter"}, sk3))
        bundle.add_assertion(
            _make_assertion("s4", "a3", id3.id, "published", {"platform": "news"}, sk3)
        )

        bundle.log.submit(m1, "manifest")
        bundle.log.submit(m2, "manifest")
        bundle.log.submit(m3, "manifest")
        for aid in ["a1", "a2", "a3"]:
            for a in bundle.assertions[aid]:
                bundle.log.submit(a, "assertion")

        result = verify_provenance(c3, bundle)
        assert result.verified
        assert result.edited == 2
        assert result.chain_completeness == "Full"
        assert result.origin == "person: person:a"
