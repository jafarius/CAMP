"""
Custom exceptions for CAMP protocol.

This module defines the exception hierarchy for CAMP, allowing for
more precise error handling and reporting.
"""

class CAMPError(Exception):
    """Base exception for all CAMP-related errors."""
    pass


class AccessMapError(CAMPError):
    """Raised when an AccessMap is invalid, malformed, or contains unsupported parameters."""
    pass


class ArtifactError(CAMPError):
    """Raised when an artifact is malformed, corrupted, or has an unsupported version."""
    pass


class MediaRefError(CAMPError):
    """Raised when a media reference cannot be accessed, read, or is too large."""
    pass


class CryptoError(CAMPError):
    """Raised when cryptographic operations fail (e.g., decryption failure due to wrong key/auth tag)."""
    pass
