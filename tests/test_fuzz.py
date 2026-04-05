"""Property-based and fuzzing tests for PRC using Hypothesis."""

import pytest
from hypothesis import given, settings, assume, strategies as st
from datetime import datetime, timezone

from prc.crypto import (
    canonical_hash,
    sign,
    verify,
    generate_key_pair,
    verify_strict,
    VerificationError,
)
from prc.models import IdentityDocument, IdentityType, AssetManifest, Assertion
from prc.log import MerkleTree, verify_inclusion, TransparencyLog
from prc.bundle import bundle_to_json, bundle_from_json
from prc.media_type import detect_media_type


class TestFuzzCanonicalHash:
    @given(st.binary(min_size=0, max_size=10000))
    @settings(max_examples=100)
    def test_hash_deterministic(self, data):
        h1 = canonical_hash(data)
        h2 = canonical_hash(data)
        assert h1 == h2

    @given(st.binary(min_size=1, max_size=1000), st.binary(min_size=1, max_size=1000))
    @settings(max_examples=50)
    def test_wrong_data_fails(self, original, tampered):
        assume(original != tampered)
        sk, pk = generate_key_pair()
        sig = sign(sk, original)
        assert not verify(pk, tampered, sig)

    @given(st.binary(min_size=0, max_size=10000))
    @settings(max_examples=100)
    def test_hash_is_hex(self, data):
        h = canonical_hash(data)
        assert len(h) == 64
        int(h, 16)


class TestFuzzSignVerify:
    @given(st.binary(min_size=1, max_size=5000))
    @settings(max_examples=50)
    def test_sign_verify_roundtrip(self, data):
        sk, pk = generate_key_pair()
        sig = sign(sk, data)
        assert verify(pk, data, sig)

    @given(st.binary(min_size=1, max_size=1000), st.binary(min_size=1, max_size=1000))
    @settings(max_examples=50)
    def test_wrong_data_fails(self, original, tampered):
        assume(original != tampered)
        sk, pk = generate_key_pair()
        sig = sign(sk, original)
        assert not verify(pk, tampered, sig)

    @given(st.binary(min_size=1, max_size=1000))
    @settings(max_examples=50)
    def test_wrong_key_fails(self, data):
        sk1, pk1 = generate_key_pair()
        _, pk2 = generate_key_pair()
        sig = sign(sk1, data)
        assert not verify(pk2, data, sig)

    @given(st.text(min_size=1, max_size=100))
    @settings(max_examples=50)
    def test_invalid_key_hex(self, bad_key):
        assert not verify(bad_key, b"data", "aabbcc")


class TestFuzzMerkleTree:
    @given(
        st.lists(
            st.text(min_size=2, max_size=64).map(lambda s: s.encode().hex()),
            min_size=1,
            max_size=50,
        )
    )
    @settings(max_examples=50)
    def test_all_leaves_verifiable(self, leaves):
        tree = MerkleTree(leaves)
        for i, leaf in enumerate(leaves):
            proof = tree.inclusion_proof(i)
            assert proof is not None
            assert verify_inclusion(leaf, proof)

    @given(
        st.lists(
            st.text(min_size=2, max_size=64).map(lambda s: s.encode().hex()),
            min_size=1,
            max_size=20,
        )
    )
    @settings(max_examples=50)
    def test_root_deterministic(self, leaves):
        t1 = MerkleTree(leaves)
        t2 = MerkleTree(leaves)
        assert t1.root() == t2.root()


class TestFuzzMediaType:
    @given(st.binary(min_size=0, max_size=10000))
    @settings(max_examples=100)
    def test_always_returns_string_or_none(self, data):
        result = detect_media_type(data)
        assert result is None or isinstance(result, str)

    def test_png_magic(self):
        assert detect_media_type(b"\x89PNG\r\n\x1a\n" + b"\x00" * 100) == "image/png"

    def test_jpeg_magic(self):
        assert detect_media_type(b"\xff\xd8\xff" + b"\x00" * 100) == "image/jpeg"

    def test_pdf_magic(self):
        assert detect_media_type(b"%PDF-1.4" + b"\x00" * 100) == "application/pdf"

    def test_empty(self):
        assert detect_media_type(b"") is None

    def test_json_text(self):
        assert detect_media_type(b'{"key": "value"}') == "application/json"

    def test_plain_text(self):
        result = detect_media_type(b"hello world this is plain text")
        assert result == "text/plain"


class TestFuzzBundleSerialization:
    @given(
        st.text(min_size=1, max_size=20),
        st.text(min_size=1, max_size=20),
    )
    @settings(max_examples=30)
    def test_bundle_roundtrip_stable(self, id_str, asset_str):
        sk, pk = generate_key_pair()
        identity = IdentityDocument(
            id=id_str,
            public_key=pk,
            type=IdentityType.PERSON,
            created_at=datetime.now(timezone.utc),
        )
        content = asset_str.encode()
        manifest = AssetManifest(
            asset_id=asset_str,
            content_hash=canonical_hash(content),
            media_type="text/plain",
            created_at=datetime.now(timezone.utc),
            creator_id=id_str,
        )
        assertion = Assertion(
            assertion_id=f"assert_{asset_str}",
            asset_id=asset_str,
            signer_id=id_str,
            assertion_type="created",
            payload={},
            created_at=datetime.now(timezone.utc),
            signature="",
        )
        assertion.signature = sign(sk, assertion.signable_dict())

        from prc.protocol import ProvenanceBundle

        bundle = ProvenanceBundle()
        bundle.add_identity(identity)
        bundle.add_manifest(manifest)
        bundle.add_assertion(assertion)

        json_str = bundle_to_json(bundle)
        bundle2 = bundle_from_json(json_str)

        assert len(bundle2.identities) == 1
        assert len(bundle2.manifests) == 1
        assert len(bundle2.assertions) == 1
