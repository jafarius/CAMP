"""
Validation utilities for CAMP data structures.

This module provides validation to ensure AccessMaps and other configurations
are structurally correct before processing, preventing opaque runtime errors.
"""

from typing import Any
from .exceptions import AccessMapError

def validate_access_map(access_map: Any) -> None:
    """
    Validate an AccessMap configuration dictionary.
    
    Args:
        access_map: Dictionary to validate
        
    Raises:
        AccessMapError: If the map is invalid, missing required fields,
                       or contains unsupported/invalid parameter values.
    """
    if not isinstance(access_map, dict):
        raise AccessMapError("AccessMap must be a JSON object (dictionary)")
    
    # Check required top-level keys
    required_keys = ['version', 'media_ref_type', 'media_ref', 'selectors', 'payload_locator']
    for key in required_keys:
        if key not in access_map:
            raise AccessMapError(f"Missing required key: '{key}'")
            
    # Version check
    version = access_map.get('version')
    if version != 1:
        raise AccessMapError(f"Unsupported version: {version}. Only version 1 is supported.")
        
    # Media reference type check
    media_ref_type = access_map.get('media_ref_type')
    if media_ref_type not in ('file', 'url'):
        raise AccessMapError(f"Unsupported media_ref_type: '{media_ref_type}'. Expected 'file' or 'url'.")
        
    if not isinstance(access_map.get('media_ref'), str):
        raise AccessMapError("media_ref must be a string")
        
    # Selectors check
    selectors = access_map.get('selectors')
    if not isinstance(selectors, list) or len(selectors) == 0:
        raise AccessMapError("selectors must be a non-empty list")
        
    for i, selector in enumerate(selectors):
        if not isinstance(selector, dict):
            raise AccessMapError(f"Selector at index {i} must be an object")
        
        sel_type = selector.get('type')
        if not sel_type:
            raise AccessMapError(f"Selector at index {i} is missing 'type'")
            
        if sel_type == 'byte_offset':
            if 'offset' not in selector or 'length' not in selector:
                raise AccessMapError(f"Selector {i} (byte_offset) missing 'offset' or 'length'")
            if not isinstance(selector['offset'], int) or selector['offset'] < 0:
                raise AccessMapError(f"Selector {i} offset must be a non-negative integer")
            if not isinstance(selector['length'], int) or selector['length'] <= 0:
                raise AccessMapError(f"Selector {i} length must be a positive integer")
                
        elif sel_type == 'byte_stride':
            for key in ('start', 'step', 'count'):
                if key not in selector:
                    raise AccessMapError(f"Selector {i} (byte_stride) missing '{key}'")
            if not isinstance(selector['start'], int) or selector['start'] < 0:
                raise AccessMapError(f"Selector {i} start must be a non-negative integer")
            if not isinstance(selector['step'], int) or selector['step'] <= 0:
                raise AccessMapError(f"Selector {i} step must be a positive integer")
            if not isinstance(selector['count'], int) or selector['count'] <= 0:
                raise AccessMapError(f"Selector {i} count must be a positive integer")
                
        elif sel_type == 'segment_hash':
            if 'start' not in selector or 'length' not in selector:
                raise AccessMapError(f"Selector {i} (segment_hash) missing 'start' or 'length'")
            if not isinstance(selector['start'], int) or selector['start'] < 0:
                raise AccessMapError(f"Selector {i} start must be a non-negative integer")
            if not isinstance(selector['length'], int) or selector['length'] <= 0:
                raise AccessMapError(f"Selector {i} length must be a positive integer")
                
        else:
            raise AccessMapError(f"Unsupported selector type: '{sel_type}' at index {i}")
            
    # Payload locator check
    locator = access_map.get('payload_locator')
    if not isinstance(locator, dict):
        raise AccessMapError("payload_locator must be an object")
    if 'type' not in locator or 'value' not in locator:
        raise AccessMapError("payload_locator missing 'type' or 'value'")
    if locator.get('type') not in ('file', 'url'):
        raise AccessMapError(f"Unsupported payload_locator type: '{locator.get('type')}'. Expected 'file' or 'url'.")
    if not isinstance(locator.get('value'), str):
        raise AccessMapError("payload_locator value must be a string")
