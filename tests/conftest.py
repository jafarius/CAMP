import os
import tempfile
import pytest

@pytest.fixture
def tmp_workspace():
    """Create a temporary workspace directory for tests."""
    with tempfile.TemporaryDirectory() as tmpdir:
        yield tmpdir

@pytest.fixture
def sample_media_file(tmp_workspace):
    """Create a temporary media file with known patterns."""
    media_path = os.path.join(tmp_workspace, "media.txt")
    with open(media_path, "wb") as f:
        # Create test data with known patterns
        f.write(b'CAMP_TEST_MEDIA_' + b'A' * 100 + b'B' * 100 + b'C' * 100)
    return media_path

@pytest.fixture
def base_access_map(sample_media_file):
    """Base access map for testing."""
    return {
        "version": 1,
        "media_ref_type": "file",
        "media_ref": sample_media_file,
        "selectors": [
            {"type": "byte_offset", "offset": 0, "length": 16},
            {"type": "byte_stride", "start": 16, "step": 2, "count": 10},
            {"type": "segment_hash", "start": 50, "length": 20}
        ],
        "payload_locator": {
            "type": "file",
            "value": os.path.join(os.path.dirname(sample_media_file), "payload.bin")
        }
    }
