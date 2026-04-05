"""
Streaming encryption and decryption for CAMP protocol.

This module implements chunked processing for large payloads, allowing
encryption and decryption with minimal memory overhead while maintaining
security against reordering, truncation, and duplication.
"""

import hashlib
import hmac
import struct
from typing import Dict, Any, BinaryIO, Optional, Tuple

from .crypto import (
    sha256, compute_map_fingerprint, derive_key, derive_chunk_nonce,
    encrypt_aes_gcm, decrypt_aes_gcm, generate_random_bytes
)
from .validation import validate_access_map
from .artifact import build_artifact, parse_artifact
from .exceptions import CryptoError, ArtifactError
from .core import derive_master_seed

CHUNK_SIZE = 64 * 1024  # 64KB chunks
TAG_SIZE = 16

class PeekableStream:
    """A simple wrapper to allow peeking 1 byte ahead in a stream."""
    def __init__(self, stream: BinaryIO):
        self.stream = stream
        self.buffer = b''
        
    def read(self, n: int) -> bytes:
        data = self.buffer
        if len(data) < n:
            data += self.stream.read(n - len(data))
            self.buffer = b''
        else:
            self.buffer = data[n:]
            data = data[:n]
        return data
        
    def peek(self, n: int) -> bytes:
        if len(self.buffer) < n:
            self.buffer += self.stream.read(n - len(self.buffer))
        return self.buffer[:n]

def encode_stream(in_stream: BinaryIO, out_stream: BinaryIO, access_map: Dict[str, Any]) -> str:
    """
    Encode payload from input stream to output stream using chunking.
    """
    validate_access_map(access_map)
    
    master_seed = derive_master_seed(access_map)
    kdf_salt = generate_random_bytes(16)
    nonce = generate_random_bytes(12)
    key = derive_key(master_seed, kdf_salt)
    mf = compute_map_fingerprint(access_map)
    
    # Encrypt payload locator (same as v1, uses base nonce)
    # This acts as the locator record in the artifact.
    payload_locator_string = access_map['payload_locator']['value']
    locator_ct = encrypt_aes_gcm(key, nonce, payload_locator_string.encode('utf-8'), mf)
    
    # Streaming encryption of payload
    chunk_index = 0
    full_ct_hash = hashlib.sha256()
    peekable = PeekableStream(in_stream)
    
    while True:
        chunk_data = peekable.read(CHUNK_SIZE)
        if chunk_index == 0 and not chunk_data:
            # Empty payload case
            is_final = True
        else:
            is_final = len(peekable.peek(1)) == 0
            
        # AAD: mf + version_byte (0x02) + final_byte (0x01=final, 0x00=mid)
        aad = mf + b'\x02' + (b'\x01' if is_final else b'\x00')
        
        chunk_nonce = derive_chunk_nonce(nonce, chunk_index)
        # Note: encrypt_aes_gcm in our crypto.py returns [ciphertext][tag]
        chunk_ct_with_tag = encrypt_aes_gcm(key, chunk_nonce, chunk_data, aad)
        
        out_stream.write(chunk_ct_with_tag)
        full_ct_hash.update(chunk_ct_with_tag)
        
        if is_final:
            break
            
        chunk_index += 1

    payload_ct_tag_hint = full_ct_hash.digest()[:4]
    return build_artifact(kdf_salt, nonce, locator_ct, payload_ct_tag_hint, version_byte=b'\x02')

def decode_stream(in_stream: BinaryIO, out_stream: BinaryIO, artifact_string: str, access_map: Dict[str, Any]) -> None:
    """
    Decode payload from input stream to output stream using chunking.
    """
    validate_access_map(access_map)
    
    version, kdf_salt, nonce, locator_ct, payload_ct_tag_hint = parse_artifact(artifact_string)
    if version != b'\x02':
        raise ArtifactError(f"Stream decoder expects v2 artifact, got v{version[0]}")
        
    master_seed = derive_master_seed(access_map)
    key = derive_key(master_seed, kdf_salt)
    mf = compute_map_fingerprint(access_map)
    
    chunk_index = 0
    full_ct_hash = hashlib.sha256()
    peekable = PeekableStream(in_stream)
    
    while True:
        # Read a chunk of ciphertext [data][tag]
        # We read CHUNK_SIZE + TAG_SIZE
        chunk_ct_with_tag = peekable.read(CHUNK_SIZE + TAG_SIZE)
        if chunk_index == 0 and not chunk_ct_with_tag:
            # Empty payload or immediate finale
            is_final = True
        else:
            is_final = len(peekable.peek(1)) == 0
            
        if chunk_ct_with_tag:
            full_ct_hash.update(chunk_ct_with_tag)
            
            aad = mf + b'\x02' + (b'\x01' if is_final else b'\x00')
            chunk_nonce = derive_chunk_nonce(nonce, chunk_index)
            
            try:
                plaintext = decrypt_aes_gcm(key, chunk_nonce, chunk_ct_with_tag, aad)
                out_stream.write(plaintext)
            except Exception as e:
                # Error might be InvalidTag from cryptography
                raise CryptoError(f"Decryption failed at chunk {chunk_index} (Final={is_final}). Artifact mismatch or tampered data.") from e
                
        if is_final:
            break
            
        chunk_index += 1
        
    # Verify the global ciphertext hash to catch truncation
    if not hmac.compare_digest(full_ct_hash.digest()[:4], payload_ct_tag_hint):
        raise CryptoError("Global ciphertext tag hint mismatch (possible truncation or data loss)")
