import os
import json
import pytest
import io
from camp.streaming import encode_stream, decode_stream
from camp.exceptions import CryptoError

def test_streaming_roundtrip(tmp_workspace, sample_media_file, base_access_map):
    # Setup
    plaintext = b"Streaming test payload " * 1000 # ~23KB
    in_stream = io.BytesIO(plaintext)
    out_stream = io.BytesIO()
    
    # Encode
    artifact = encode_stream(in_stream, out_stream, base_access_map)
    assert isinstance(artifact, str)
    assert len(artifact) > 0
    
    # Decode
    ciphertext = out_stream.getvalue()
    in_stream_dec = io.BytesIO(ciphertext)
    out_stream_dec = io.BytesIO()
    
    decode_stream(in_stream_dec, out_stream_dec, artifact, base_access_map)
    assert out_stream_dec.getvalue() == plaintext

def test_streaming_empty_payload(base_access_map):
    in_stream = io.BytesIO(b"")
    out_stream = io.BytesIO()
    
    artifact = encode_stream(in_stream, out_stream, base_access_map)
    
    in_stream_dec = io.BytesIO(out_stream.getvalue())
    out_stream_dec = io.BytesIO()
    decode_stream(in_stream_dec, out_stream_dec, artifact, base_access_map)
    assert out_stream_dec.getvalue() == b""

def test_streaming_truncation_detection(base_access_map):
    plaintext = b"Long enough payload to have multiple chunks" * 2000 # ~80KB > 64KB
    in_stream = io.BytesIO(plaintext)
    out_stream = io.BytesIO()
    
    artifact = encode_stream(in_stream, out_stream, base_access_map)
    ciphertext = out_stream.getvalue()
    
    # Truncate ciphertext by removing last 10 bytes
    truncated_ct = ciphertext[:-10]
    in_stream_dec = io.BytesIO(truncated_ct)
    out_stream_dec = io.BytesIO()
    
    with pytest.raises(CryptoError, match="Global ciphertext tag hint mismatch|Decryption failed"):
        decode_stream(in_stream_dec, out_stream_dec, artifact, base_access_map)

def test_streaming_large_payload(base_access_map):
    # Test with exactly 1.5 chunks to exercise the middle-final boundary
    # 64KB * 1.5 = 96KB
    plaintext = os.urandom(96 * 1024)
    in_stream = io.BytesIO(plaintext)
    out_stream = io.BytesIO()
    
    artifact = encode_stream(in_stream, out_stream, base_access_map)
    
    in_stream_dec = io.BytesIO(out_stream.getvalue())
    out_stream_dec = io.BytesIO()
    decode_stream(in_stream_dec, out_stream_dec, artifact, base_access_map)
    assert out_stream_dec.getvalue() == plaintext
