import os
import pytest
from camp.crypto import (
    derive_key, derive_nonce2, secure_zero, sha256
)
from camp.exceptions import CryptoError

def test_derive_key_determinism():
    seed = b'A' * 32
    salt = b'S' * 16
    key1 = derive_key(seed, salt, iterations=1000) # Fast for tests
    key2 = derive_key(seed, salt, iterations=1000)
    assert key1 == key2
    assert len(key1) == 32

def test_derive_key_invalid_inputs():
    with pytest.raises(CryptoError, match="Master seed must be 32 bytes"):
        derive_key(b'short', b'S' * 16)
        
    with pytest.raises(CryptoError, match="Salt must be 16 bytes"):
        derive_key(b'A' * 32, b'short')

def test_derive_nonce2():
    nonce = b'N' * 12
    nonce2 = derive_nonce2(nonce)
    assert len(nonce2) == 12
    assert nonce != nonce2
    
def test_secure_zero():
    secret = bytearray(b"my super secret key material")
    assert any(b != 0 for b in secret)
    secure_zero(secret)
    assert all(b == 0 for b in secret)

def test_secure_zero_type_error():
    # Calling on immutable bytes should raise TypeError
    secret = b"immutable"
    with pytest.raises(TypeError):
        secure_zero(secret)
