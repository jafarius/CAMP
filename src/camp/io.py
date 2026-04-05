import os
import urllib.request
import urllib.parse
from pathlib import Path
from typing import BinaryIO, ContextManager
import contextlib

from .exceptions import MediaRefError

MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB limit


def fetch_media_ref(media_ref: str, media_ref_type: str) -> bytes:
    """
    Fetch MediaRef content.
    
    Retrieves the content of a media reference for context extraction.
    The media reference is never modified, only read.
    
    Args:
        media_ref: Path or URL to the media reference
        media_ref_type: Type of reference ('file' or 'url')
        
    Returns:
        Raw bytes of the media reference content
        
    Raises:
        MediaRefError: If media_ref_type is not supported, or access fails
    """
    if media_ref_type == "url":
        parsed = urllib.parse.urlparse(media_ref)
        if parsed.scheme not in ('http', 'https'):
            raise MediaRefError(f"Unsupported URL scheme: {parsed.scheme}")
            
        try:
            with urllib.request.urlopen(media_ref, timeout=30) as response:
                content = response.read(MAX_FILE_SIZE + 1)
                if len(content) > MAX_FILE_SIZE:
                    raise MediaRefError(f"Media reference exceeds size limit ({MAX_FILE_SIZE} bytes)")
                return content
        except Exception as e:
            raise MediaRefError(f"Failed to fetch media URL: {e}")
            
    elif media_ref_type == "file":
        path = Path(media_ref)
        if not path.is_file():
            raise MediaRefError(f"Media file not found or not a file: {media_ref}")
        if path.stat().st_size > MAX_FILE_SIZE:
            raise MediaRefError(f"Media file exceeds size limit ({MAX_FILE_SIZE} bytes)")
            
        try:
            with open(media_ref, 'rb') as f:
                return f.read()
        except Exception as e:
            raise MediaRefError(f"Failed to read media file: {e}")
    else:
        raise MediaRefError(f"Unsupported media_ref_type: {media_ref_type}")


def fetch_payload_ciphertext(payload_locator: str, locator_type: str) -> bytes:
    """
    Fetch payload ciphertext from locator.
    
    Retrieves encrypted payload data from the location specified in the
    decrypted payload locator.
    
    Args:
        payload_locator: Path or URL where payload ciphertext is stored
        locator_type: Type of locator ('file' or 'url')
        
    Returns:
        Encrypted payload bytes
        
    Raises:
        MediaRefError: If locator_type is not supported or access fails
    """
    if locator_type == "url":
        parsed = urllib.parse.urlparse(payload_locator)
        if parsed.scheme not in ('http', 'https'):
            raise MediaRefError(f"Unsupported URL scheme: {parsed.scheme}")
            
        try:
            with urllib.request.urlopen(payload_locator, timeout=30) as response:
                return response.read()
        except Exception as e:
            raise MediaRefError(f"Failed to fetch payload from URL: {e}")
            
    elif locator_type == "file":
        path = Path(payload_locator)
        if not path.is_file():
            raise MediaRefError(f"Payload file not found or not a file: {payload_locator}")
            
        try:
            with open(payload_locator, 'rb') as f:
                return f.read()
        except Exception as e:
            raise MediaRefError(f"Failed to read payload file: {e}")
    else:
        raise MediaRefError(f"Unsupported locator_type: {locator_type}")


def save_payload_ciphertext(payload_ciphertext: bytes, payload_locator: str, locator_type: str) -> None:
    """
    Save payload ciphertext to locator.
    
    Stores encrypted payload data at the specified location. For file locators,
    creates parent directories as needed. For URL locators, provides instructions
    for manual upload.
    
    Args:
        payload_ciphertext: Encrypted payload bytes to store
        payload_locator: Path or URL where to store the ciphertext
        locator_type: Type of locator ('file' or 'url')
        
    Raises:
        ValueError: If locator_type is not supported
        IOError: If file cannot be written
    
    Note:
        URL locators require manual upload - instructions are printed to console
    """
    if locator_type == "file":
        # Ensure parent directories exist
        Path(payload_locator).parent.mkdir(parents=True, exist_ok=True)
        with open(payload_locator, 'wb') as f:
            f.write(payload_ciphertext)
    elif locator_type == "url":
        print(f"Upload payload ciphertext to: {payload_locator}")
        print(f"Payload size: {len(payload_ciphertext)} bytes")
    else:
        raise ValueError(f"Unsupported locator_type: {locator_type}")


def save_artifact(artifact_string: str, artifact_path: str) -> None:
    """
    Save artifact string to file.
    
    Writes the base58-encoded artifact to a text file with proper line ending.
    Creates parent directories if they don't exist.
    
    Args:
        artifact_string: Base58-encoded artifact
        artifact_path: File path where to save the artifact
        
    Raises:
        IOError: If file cannot be written
    """
    Path(artifact_path).parent.mkdir(parents=True, exist_ok=True)
    with open(artifact_path, 'w') as f:
        f.write(artifact_string + '\n')


def load_artifact(artifact_path: str) -> str:
    """
    Load artifact string from file.
    
    Reads a base58-encoded artifact from a text file, stripping any
    trailing whitespace or newlines.
    
    Args:
        artifact_path: File path to read the artifact from
        
    Returns:
        Base58-encoded artifact string
        
    Raises:
        IOError: If file cannot be read
    """
    with open(artifact_path, 'r') as f:
        return f.read().strip()


@contextlib.contextmanager
def open_payload_ciphertext_stream(payload_locator: str, locator_type: str) -> ContextManager[BinaryIO]:
    """
    Open a readable binary stream for the payload ciphertext.
    
    Args:
        payload_locator: Path or URL
        locator_type: 'file' or 'url'
        
    Yields:
        Readable binary stream
    """
    if locator_type == 'file':
        path = Path(payload_locator)
        if not path.is_file():
            raise MediaRefError(f"Payload file not found: {payload_locator}")
        with open(payload_locator, 'rb') as f:
            yield f
    elif locator_type == 'url':
        parsed = urllib.parse.urlparse(payload_locator)
        if parsed.scheme not in ('http', 'https'):
            raise MediaRefError(f"Unsupported URL scheme: {parsed.scheme}")
        try:
            with urllib.request.urlopen(payload_locator, timeout=30) as response:
                yield response
        except Exception as e:
            raise MediaRefError(f"Failed to open payload URL: {e}")
    else:
        raise MediaRefError(f"Unsupported locator_type: {locator_type}")


@contextlib.contextmanager
def open_payload_output_stream(payload_locator: str, locator_type: str) -> ContextManager[BinaryIO]:
    """
    Open a writable binary stream for the payload ciphertext.
    """
    if locator_type == 'file':
        Path(payload_locator).parent.mkdir(parents=True, exist_ok=True)
        with open(payload_locator, 'wb') as f:
            yield f
    elif locator_type == 'url':
        # URL writing is manual
        print(f"Streaming upload to URL is not supported. Please write to file and upload manually to: {payload_locator}")
        raise MediaRefError(f"Streaming write to URL {payload_locator} is not supported.")
    else:
        raise MediaRefError(f"Unsupported locator_type: {locator_type}")
