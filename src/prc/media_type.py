"""Media type detection from file bytes."""

from typing import Optional

MAGIC_PREFIXES = [
    (b"\x89PNG\r\n\x1a\n", 8, "image/png"),
    (b"\xff\xd8\xff", 3, "image/jpeg"),
    (b"GIF87a", 6, "image/gif"),
    (b"GIF89a", 6, "image/gif"),
    (b"\x00\x00\x01\x00", 4, "image/x-icon"),
    (b"BM", 2, "image/bmp"),
    (b"%PDF", 4, "application/pdf"),
    (b"PK\x03\x04", 4, "application/zip"),
    (b"\x1f\x8b", 2, "application/gzip"),
    (b"\x7fELF", 4, "application/x-executable"),
    (b"ID3", 3, "audio/mpeg"),
    (b"\xff\xfb", 2, "audio/mpeg"),
    (b"OggS", 4, "audio/ogg"),
]


def detect_media_type(data: bytes) -> Optional[str]:
    """Detect media type from file magic bytes."""
    if not data:
        return None

    for magic, length, media_type in MAGIC_PREFIXES:
        if data[:length] == magic:
            if media_type == "image/bmp" and data[:4] == b"RIFF":
                if b"WEBP" in data[:16]:
                    return "image/webp"
                if b"WAVE" in data[:16]:
                    return "audio/wav"
            return media_type

    if len(data) > 8 and data[4:8] == b"ftyp":
        return "video/mp4"

    try:
        text = data[:1024].decode("utf-8")
        if text.strip().startswith("{") or text.strip().startswith("["):
            return "application/json"
        if "<html" in text.lower() or "<!doctype" in text.lower():
            return "text/html"
        return "text/plain"
    except (UnicodeDecodeError, ValueError):
        pass

    return "application/octet-stream"
