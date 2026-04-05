import hashlib
import hmac
from typing import Any, Dict, Tuple, Union

import cbor2
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519


class CryptoError(Exception):
    pass


class VerificationError(CryptoError):
    pass


def canonical_hash(data: Union[bytes, Dict[str, Any], Any]) -> str:
    """Compute SHA-256 hash of canonical CBOR bytes."""
    if isinstance(data, bytes):
        data_bytes = data
    else:
        data_bytes = cbor2.dumps(data, canonical=True)
    return hashlib.sha256(data_bytes).hexdigest()


def stream_hash(file_path: str, chunk_size: int = 8 * 1024 * 1024) -> str:
    """Compute SHA-256 hash of a file without loading it entirely into memory."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def secure_zero(data: bytearray) -> None:
    """Overwrite a bytearray with zeros to prevent key material lingering in memory."""
    for i in range(len(data)):
        data[i] = 0


def constant_time_compare(a: bytes, b: bytes) -> bool:
    """Constant-time comparison to prevent timing attacks."""
    return hmac.compare_digest(a, b)


def sign(private_key_hex: str, data: Union[bytes, Dict[str, Any]]) -> str:
    """Sign data using Ed25519 private key. Returns hex signature."""
    if isinstance(data, dict):
        data_bytes = cbor2.dumps(data, canonical=True)
    else:
        data_bytes = data

    try:
        sk_bytes = bytes.fromhex(private_key_hex)
    except ValueError as e:
        raise CryptoError(f"Invalid private key hex: {e}")

    try:
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(sk_bytes)
        signature = private_key.sign(data_bytes)
        return signature.hex()
    except ValueError as e:
        raise CryptoError(f"Invalid private key format: {e}")
    finally:
        secure_zero(bytearray(sk_bytes))


def verify(public_key_hex: str, data: Union[bytes, Dict[str, Any]], signature_hex: str) -> bool:
    """Verify Ed25519 signature. Returns True if valid, False if invalid."""
    if isinstance(data, dict):
        data_bytes = cbor2.dumps(data, canonical=True)
    else:
        data_bytes = data

    try:
        pk_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
    except ValueError:
        return False

    try:
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(pk_bytes)
        public_key.verify(sig_bytes, data_bytes)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_strict(
    public_key_hex: str, data: Union[bytes, Dict[str, Any]], signature_hex: str
) -> None:
    """Verify Ed25519 signature. Raises VerificationError on failure."""
    if isinstance(data, dict):
        data_bytes = cbor2.dumps(data, canonical=True)
    else:
        data_bytes = data

    try:
        pk_bytes = bytes.fromhex(public_key_hex)
        sig_bytes = bytes.fromhex(signature_hex)
    except ValueError as e:
        raise VerificationError(f"Invalid hex encoding: {e}")

    try:
        public_key = ed25519.Ed25519PublicKey.from_public_bytes(pk_bytes)
    except ValueError as e:
        raise VerificationError(f"Invalid public key length or format: {e}")

    try:
        public_key.verify(sig_bytes, data_bytes)
    except InvalidSignature:
        raise VerificationError("Signature verification failed")


def generate_key_pair() -> Tuple[str, str]:
    """Generate a new Ed25519 key pair. Returns (private_key_hex, public_key_hex)."""
    private_key = ed25519.Ed25519PrivateKey.generate()
    public_key = private_key.public_key()

    sk_hex = private_key.private_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PrivateFormat.Raw,
        encryption_algorithm=serialization.NoEncryption(),
    ).hex()

    pk_hex = public_key.public_bytes(
        encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw
    ).hex()

    return sk_hex, pk_hex
