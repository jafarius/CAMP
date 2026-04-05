"""
CLI interface for CAMP protocol.

Provides command-line interface for encoding and decoding operations using
the CAMP protocol. Supports both file and URL-based media references and
payload locators.

Commands:
- encode: Encrypt payload using AccessMap configuration
- decode: Decrypt payload using artifact and AccessMap
- inspect: View metadata inside a CAMP artifact
- validate: Validate an AccessMap structure
- version: Print package version
"""

import argparse
import base64
import json
import sys
from pathlib import Path
from .core import encode_payload, decode_payload
from .streaming import encode_stream, decode_stream
from .io import (
    save_payload_ciphertext, save_artifact, load_artifact,
    open_payload_ciphertext_stream, open_payload_output_stream
)
from .artifact import parse_artifact
from .validation import validate_access_map
from .exceptions import CAMPError
from .logging_config import setup_logging, get_logger
from . import __version__

logger = get_logger(__name__)

def load_access_map(map_path: str) -> dict:
    """Load AccessMap from JSON file."""
    try:
        with open(map_path, 'r') as f:
            return json.load(f)
    except Exception as e:
        logger.error(f"Error loading access map: {e}")
        sys.exit(1)


def load_payload(payload_path: str) -> bytes:
    """Load payload from file."""
    try:
        with open(payload_path, 'rb') as f:
            return f.read()
    except Exception as e:
        logger.error(f"Error loading payload: {e}")
        sys.exit(1)


def save_output(data: bytes, output_path: str) -> None:
    """Save output data to file."""
    try:
        Path(output_path).parent.mkdir(parents=True, exist_ok=True)
        with open(output_path, 'wb') as f:
            f.write(data)
    except Exception as e:
        logger.error(f"Error saving output: {e}")
        sys.exit(1)


def cmd_encode(args) -> None:
    """Handle encode command using streaming by default."""
    try:
        access_map = load_access_map(args.map)
        
        # We'll use streaming encode by default to be memory efficient
        logger.info(f"Encoding payload from {args.input} (streaming)...")
        
        payload_locator = access_map['payload_locator']['value']
        locator_type = access_map['payload_locator']['type']
        
        with open(args.input, 'rb') as in_f:
            with open_payload_output_stream(payload_locator, locator_type) as out_f:
                artifact_string = encode_stream(in_f, out_f, access_map)
        
        # Save artifact
        save_artifact(artifact_string, args.artifact)
        
        logger.info(f"Encoded successfully. Artifact saved to: {args.artifact}")
        
    except CAMPError as e:
        logger.error(f"CAMP Error: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Encoding failed: {e}")
        sys.exit(1)


def cmd_decode(args) -> None:
    """Handle decode command. Supports both v1 (legacy) and v2 (streaming) artifacts."""
    try:
        access_map = load_access_map(args.map)
        artifact_string = load_artifact(args.artifact)
        
        # Peek at the version
        version, _, _, _, _ = parse_artifact(artifact_string)
        
        logger.info(f"Decoding payload (v{version[0]}) via artifact {args.artifact}...")
        
        if version == b'\x02':
            # Use streaming decode
            payload_locator = access_map['payload_locator']['value']
            locator_type = access_map['payload_locator']['type']
            
            with open_payload_ciphertext_stream(payload_locator, locator_type) as in_f:
                with open(args.output, 'wb') as out_f:
                    decode_stream(in_f, out_f, artifact_string, access_map)
        else:
            # Fallback to legacy v1 decode (in-memory)
            payload_bytes = decode_payload(artifact_string, access_map)
            save_output(payload_bytes, args.output)
        
        logger.info(f"Decoded successfully. Output saved to: {args.output}")
        
    except CAMPError as e:
        logger.error(f"CAMP Error: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Decoding failed: {e}")
        sys.exit(1)


def cmd_inspect(args) -> None:
    """Handle inspect command to view artifact metadata."""
    try:
        artifact_string = load_artifact(args.artifact)
        
        # We manually decode some parts or use parse_artifact
        try:
            version, kdf_salt, nonce, locator_ct, payload_ct_tag_hint = parse_artifact(artifact_string)
            
            print(f"Artifact Inspection ({args.artifact}):")
            print(f"  Version: {version[0]}")
            print(f"  Valid CRC: Yes")
            print(f"  Salt: {base64.b16encode(kdf_salt).decode('ascii')}")
            print(f"  Nonce: {base64.b16encode(nonce).decode('ascii')}")
            print(f"  Locator Encrypted Size: {len(locator_ct)} bytes")
            print(f"  Payload Tag Hint: {base64.b16encode(payload_ct_tag_hint).decode('ascii')}")
            
        except CAMPError as e:
            logger.error(f"Invalid artifact: {e}")
            sys.exit(1)
            
    except Exception as e:
        logger.error(f"Inspection failed: {e}")
        sys.exit(1)


def cmd_validate(args) -> None:
    """Handle validate command to check an AccessMap."""
    try:
        access_map = load_access_map(args.map)
        validate_access_map(access_map)
        logger.info(f"AccessMap is perfectly valid: {args.map}")
    except CAMPError as e:
        logger.error(f"Validation failed: {e}")
        sys.exit(1)
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        sys.exit(1)


def cmd_version(args) -> None:
    """Handle version command."""
    print(f"CAMP version {__version__}")


def main() -> None:
    """Main CLI entry point."""
    parser = argparse.ArgumentParser(description="CAMP: Ciphered Access Mapping Protocol")
    
    # Global flags
    parser.add_argument('-v', '--verbose', action='store_true', help='Enable verbose output (DEBUG)')
    parser.add_argument('-q', '--quiet', action='store_true', help='Suppress output except for errors')
    
    subparsers = parser.add_subparsers(dest='command', help='Commands')
    
    # Encode command
    encode_parser = subparsers.add_parser('encode', help='Encode payload')
    encode_parser.add_argument('--map', required=True, help='AccessMap JSON file')
    encode_parser.add_argument('--in', dest='input', required=True, help='Input payload file')
    encode_parser.add_argument('--artifact', required=True, help='Output artifact file')
    
    # Decode command
    decode_parser = subparsers.add_parser('decode', help='Decode payload')
    decode_parser.add_argument('--map', required=True, help='AccessMap JSON file')
    decode_parser.add_argument('--artifact', required=True, help='Input artifact file')
    decode_parser.add_argument('--out', dest='output', required=True, help='Output payload file')
    
    # Inspect command
    inspect_parser = subparsers.add_parser('inspect', help='Inspect artifact metadata')
    inspect_parser.add_argument('--artifact', required=True, help='Input artifact file')
    
    # Validate command
    validate_parser = subparsers.add_parser('validate', help='Validate AccessMap JSON')
    validate_parser.add_argument('--map', required=True, help='AccessMap JSON file')
    
    # Version command
    subparsers.add_parser('version', help='Show package version')
    
    args = parser.parse_args()
    
    setup_logging(verbose=args.verbose, quiet=args.quiet)
    
    if args.command == 'encode':
        cmd_encode(args)
    elif args.command == 'decode':
        cmd_decode(args)
    elif args.command == 'inspect':
        cmd_inspect(args)
    elif args.command == 'validate':
        cmd_validate(args)
    elif args.command == 'version':
        cmd_version(args)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == '__main__':
    main()
