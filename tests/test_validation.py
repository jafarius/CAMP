import pytest
import copy
from camp.validation import validate_access_map
from camp.exceptions import AccessMapError

def test_valid_access_map(base_access_map):
    # Should not raise any exception
    validate_access_map(base_access_map)

def test_not_a_dict():
    with pytest.raises(AccessMapError, match="must be a JSON object"):
        validate_access_map(["not", "a", "dict"])

@pytest.mark.parametrize("missing_key", [
    "version", "media_ref_type", "media_ref", "selectors", "payload_locator"
])
def test_missing_required_keys(base_access_map, missing_key):
    del base_access_map[missing_key]
    with pytest.raises(AccessMapError, match=f"Missing required key: '{missing_key}'"):
        validate_access_map(base_access_map)

def test_invalid_version(base_access_map):
    base_access_map["version"] = 2
    with pytest.raises(AccessMapError, match="Unsupported version"):
        validate_access_map(base_access_map)

def test_invalid_media_ref_type(base_access_map):
    base_access_map["media_ref_type"] = "s3"
    with pytest.raises(AccessMapError, match="Unsupported media_ref_type"):
        validate_access_map(base_access_map)

def test_empty_selectors(base_access_map):
    base_access_map["selectors"] = []
    with pytest.raises(AccessMapError, match="must be a non-empty list"):
        validate_access_map(base_access_map)

def test_invalid_selector_type(base_access_map):
    base_access_map["selectors"][0] = {"type": "magic", "value": 42}
    with pytest.raises(AccessMapError, match="Unsupported selector type: 'magic'"):
        validate_access_map(base_access_map)

def test_invalid_byte_offset(base_access_map):
    base_access_map["selectors"] = [{"type": "byte_offset", "offset": -1, "length": 10}]
    with pytest.raises(AccessMapError, match="offset must be a non-negative integer"):
        validate_access_map(base_access_map)
        
    base_access_map["selectors"] = [{"type": "byte_offset", "offset": 10, "length": 0}]
    with pytest.raises(AccessMapError, match="length must be a positive integer"):
        validate_access_map(base_access_map)

def test_invalid_byte_stride(base_access_map):
    base_access_map["selectors"] = [{"type": "byte_stride", "start": 0, "step": -1, "count": 10}]
    with pytest.raises(AccessMapError, match="step must be a positive integer"):
        validate_access_map(base_access_map)

def test_invalid_segment_hash(base_access_map):
    base_access_map["selectors"] = [{"type": "segment_hash", "length": 10}]
    with pytest.raises(AccessMapError, match="missing 'start' or 'length'"):
        validate_access_map(base_access_map)

def test_invalid_payload_locator(base_access_map):
    base_access_map["payload_locator"]["type"] = "ftp"
    with pytest.raises(AccessMapError, match="Unsupported payload_locator type"):
        validate_access_map(base_access_map)
