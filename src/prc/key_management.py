"""Abstract key management interface with file, env, and HSM/KMS backends."""

import os
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Optional


class KeyProvider(ABC):
    """Abstract interface for private key storage and signing."""

    @abstractmethod
    def get_public_key_hex(self) -> str:
        pass

    @abstractmethod
    def sign(self, data: bytes) -> str:
        pass

    @abstractmethod
    def destroy(self) -> None:
        pass


class FileKeyProvider(KeyProvider):
    """Reads Ed25519 private key from a file."""

    def __init__(self, path: str):
        from prc.crypto import sign

        self._path = Path(path)
        self._key_hex = self._path.read_text().strip()
        self._public_key_hex: Optional[str] = None
        self._sign_fn = sign
        self._compute_public_key()

    def _compute_public_key(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        sk_bytes = bytes.fromhex(self._key_hex)
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(sk_bytes)
        public_key = private_key.public_key()
        self._public_key_hex = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    def get_public_key_hex(self) -> str:
        if self._public_key_hex is None:
            self._compute_public_key()
        assert self._public_key_hex is not None
        return self._public_key_hex

    def sign(self, data: bytes) -> str:
        return self._sign_fn(self._key_hex, data)

    def destroy(self) -> None:
        self._key_hex = ""
        self._public_key_hex = None


class EnvKeyProvider(KeyProvider):
    """Reads Ed25519 private key from an environment variable."""

    def __init__(self, env_var: str = "PRC_PRIVATE_KEY"):
        from prc.crypto import sign

        self._env_var = env_var
        self._key_hex = os.environ.get(env_var, "").strip()
        if not self._key_hex:
            raise ValueError(f"Environment variable {env_var} is not set")
        self._public_key_hex: Optional[str] = None
        self._sign_fn = sign
        self._compute_public_key()

    def _compute_public_key(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        sk_bytes = bytes.fromhex(self._key_hex)
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(sk_bytes)
        public_key = private_key.public_key()
        self._public_key_hex = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    def get_public_key_hex(self) -> str:
        assert self._public_key_hex is not None
        return self._public_key_hex

    def sign(self, data: bytes) -> str:
        return self._sign_fn(self._key_hex, data)

    def destroy(self) -> None:
        self._key_hex = ""
        self._public_key_hex = None


class HexKeyProvider(KeyProvider):
    """Uses a raw hex string as the private key."""

    def __init__(self, key_hex: str):
        from prc.crypto import sign

        if len(key_hex) != 64 or not all(c in "0123456789abcdef" for c in key_hex.lower()):
            raise ValueError("Key must be a 64-character hex string")
        self._key_hex = key_hex.lower()
        self._public_key_hex: Optional[str] = None
        self._sign_fn = sign
        self._compute_public_key()

    def _compute_public_key(self) -> None:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ed25519

        sk_bytes = bytes.fromhex(self._key_hex)
        private_key = ed25519.Ed25519PrivateKey.from_private_bytes(sk_bytes)
        public_key = private_key.public_key()
        self._public_key_hex = public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        ).hex()

    def get_public_key_hex(self) -> str:
        assert self._public_key_hex is not None
        return self._public_key_hex

    def sign(self, data: bytes) -> str:
        return self._sign_fn(self._key_hex, data)

    def destroy(self) -> None:
        self._key_hex = ""
        self._public_key_hex = None


class MockKeyProvider(KeyProvider):
    """In-memory key provider for testing."""

    def __init__(self, key_hex: Optional[str] = None):
        from prc.crypto import generate_key_pair, sign

        self._public_key_hex: Optional[str] = None
        if key_hex is None:
            key_hex, pk_hex = generate_key_pair()
            self._public_key_hex = pk_hex
        else:
            self._public_key_hex = None
        self._key_hex = key_hex
        self._sign_fn = sign
        self._destroyed = False

    def get_public_key_hex(self) -> str:
        if self._public_key_hex is None:
            from cryptography.hazmat.primitives import serialization
            from cryptography.hazmat.primitives.asymmetric import ed25519

            sk_bytes = bytes.fromhex(self._key_hex)
            private_key = ed25519.Ed25519PrivateKey.from_private_bytes(sk_bytes)
            public_key = private_key.public_key()
            self._public_key_hex = public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw,
            ).hex()
        assert self._public_key_hex is not None
        return self._public_key_hex

    def sign(self, data: bytes) -> str:
        if self._destroyed:
            raise RuntimeError("Key provider has been destroyed")
        return self._sign_fn(self._key_hex, data)

    def destroy(self) -> None:
        self._key_hex = ""
        self._public_key_hex = None
        self._destroyed = True
