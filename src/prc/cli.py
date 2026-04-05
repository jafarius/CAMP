"""PRC CLI for managing content provenance."""

import json
import logging
import os
import sys
import argparse
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

from .models import IdentityDocument, IdentityType, AssetManifest, Assertion, AssertionType
from .crypto import generate_key_pair, canonical_hash, sign
from .protocol import ProvenanceBundle, verify_provenance, VerificationResult
from .bundle import load_bundle, save_bundle

logger = logging.getLogger("prc")

MAX_FILE_SIZE = 500 * 1024 * 1024  # 500 MB


def _read_private_key(key_arg: str) -> str:
    """Read private key from file path or environment variable."""
    env_val = os.environ.get("PRC_PRIVATE_KEY")
    if env_val:
        return env_val.strip()
    key_path = Path(key_arg)
    if key_path.is_file():
        return key_path.read_text().strip()
    if len(key_arg) == 64 and all(c in "0123456789abcdef" for c in key_arg.lower()):
        return key_arg.strip().lower()
    raise ValueError(
        f"Cannot read private key from '{key_arg}'. "
        "Set PRC_PRIVATE_KEY env var, pass a file path, or provide a 64-char hex key."
    )


def _read_file_safe(path: Path) -> bytes:
    size = path.stat().st_size
    if size > MAX_FILE_SIZE:
        raise ValueError(f"File too large: {size} bytes (max {MAX_FILE_SIZE})")
    return path.read_bytes()


def main():
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )

    parser = argparse.ArgumentParser(description="PRC: Provenance Protocol CLI")
    parser.add_argument("--bundle", default="bundle.json", help="Path to the provenance bundle")
    parser.add_argument("--verbose", "-v", action="store_true", help="Enable debug logging")
    subparsers = parser.add_subparsers(dest="command")

    init_parser = subparsers.add_parser("init-identity", help="Initialize a new identity")
    init_parser.add_argument("name", help="Name/ID for the identity")
    init_parser.add_argument("--type", choices=[t.value for t in IdentityType], default="person")
    init_parser.add_argument(
        "--out-key", help="File to save private key", default="private_key.hex"
    )
    init_parser.add_argument("--expires-at", help="ISO 8601 expiration datetime", default=None)

    capture_parser = subparsers.add_parser("capture", help="Record original capture of a file")
    capture_parser.add_argument("file", help="File to record")
    capture_parser.add_argument("identity_id", help="ID of the capturing identity")
    capture_parser.add_argument(
        "private_key", help="Hex private key, file path, or set PRC_PRIVATE_KEY env"
    )
    capture_parser.add_argument("--asset-id", help="Optional custom asset ID")
    capture_parser.add_argument("--media-type", default="application/octet-stream")

    edit_parser = subparsers.add_parser("edit", help="Record an edit of a file")
    edit_parser.add_argument("file", help="New file")
    edit_parser.add_argument("parent_ids", nargs="+", help="Parent asset ID(s)")
    edit_parser.add_argument("identity_id", help="ID of the editing identity")
    edit_parser.add_argument(
        "private_key", help="Hex private key, file path, or set PRC_PRIVATE_KEY env"
    )
    edit_parser.add_argument("--op", default="edit", help="Operation type")

    verify_parser = subparsers.add_parser("verify", help="Verify a file's provenance")
    verify_parser.add_argument("file", help="File to verify")

    log_parser = subparsers.add_parser("log-status", help="Show transparency log state")

    serve_parser = subparsers.add_parser("serve", help="Start the networked log server")
    serve_parser.add_argument("--host", default="0.0.0.0", help="Host to bind to")
    serve_parser.add_argument("--port", type=int, default=8080, help="Port to bind to")
    serve_parser.add_argument("--db", default="prc_log.db", help="Path to SQLite database")
    serve_parser.add_argument("--key", help="Hex server private key (optional)")

    args = parser.parse_args()

    if args.verbose:
        logging.getLogger("prc").setLevel(logging.DEBUG)

    bundle_path = Path(args.bundle)
    bundle = load_bundle(bundle_path)

    if args.command == "init-identity":
        sk, pk = generate_key_pair()
        expires_at = None
        if args.expires_at:
            expires_at = datetime.fromisoformat(args.expires_at)
        identity = IdentityDocument(
            id=args.name,
            public_key=pk,
            type=IdentityType(args.type),
            created_at=datetime.now(timezone.utc),
            expires_at=expires_at,
        )
        bundle.add_identity(identity)
        log_entry = bundle.log.submit(identity, "identity")
        bundle.add_log_entry(log_entry)
        save_bundle(bundle, bundle_path)
        with open(args.out_key, "w") as f:
            f.write(sk)
        logger.info("Identity %s created. Public Key: %s", args.name, pk)
        logger.info("Private key saved to %s", args.out_key)
        print(f"Identity {args.name} created. Public Key: {pk}")
        print(f"Private key saved to {args.out_key}")

    elif args.command == "capture":
        file_path = Path(args.file)
        if not file_path.exists():
            logger.error("File %s not found.", args.file)
            print(f"Error: File {args.file} not found.")
            return

        try:
            private_key = _read_private_key(args.private_key)
        except ValueError as e:
            logger.error("Key error: %s", e)
            print(f"Error: {e}")
            return

        try:
            content = _read_file_safe(file_path)
        except ValueError as e:
            logger.error("File error: %s", e)
            print(f"Error: {e}")
            return

        content_hash = canonical_hash(content)
        asset_id = args.asset_id or f"asset_{content_hash[:8]}"

        manifest = AssetManifest(
            asset_id=asset_id,
            content_hash=content_hash,
            media_type=args.media_type,
            created_at=datetime.now(timezone.utc),
            creator_id=args.identity_id,
        )
        bundle.add_manifest(manifest)

        assertion = Assertion(
            assertion_id=f"assert_{datetime.now(timezone.utc).isoformat()}",
            asset_id=asset_id,
            signer_id=args.identity_id,
            assertion_type="captured_by_device"
            if bundle.identities.get(
                args.identity_id,
                IdentityDocument(
                    id="",
                    public_key="",
                    type=IdentityType.PERSON,
                    created_at=datetime.now(timezone.utc),
                ),
            ).type
            == IdentityType.DEVICE
            else "created",
            payload={"source": "capture"},
            created_at=datetime.now(timezone.utc),
            signature="",
        )
        assertion.signature = sign(private_key, assertion.signable_dict())
        bundle.add_assertion(assertion)

        bundle.log.submit(manifest, "manifest")
        bundle.log.submit(assertion, "assertion")
        save_bundle(bundle, bundle_path)
        logger.info("Asset %s captured.", asset_id)
        print(f"Asset {asset_id} captured and recorded in bundle.")

    elif args.command == "edit":
        file_path = Path(args.file)
        if not file_path.exists():
            logger.error("File %s not found.", args.file)
            print(f"Error: File {args.file} not found.")
            return

        try:
            private_key = _read_private_key(args.private_key)
        except ValueError as e:
            logger.error("Key error: %s", e)
            print(f"Error: {e}")
            return

        try:
            content = _read_file_safe(file_path)
        except ValueError as e:
            logger.error("File error: %s", e)
            print(f"Error: {e}")
            return

        content_hash = canonical_hash(content)
        asset_id = f"asset_{content_hash[:8]}"

        manifest = AssetManifest(
            asset_id=asset_id,
            content_hash=content_hash,
            media_type="application/octet-stream",
            created_at=datetime.now(timezone.utc),
            creator_id=args.identity_id,
            parent_asset_ids=args.parent_ids,
        )
        bundle.add_manifest(manifest)

        assertion = Assertion(
            assertion_id=f"assert_{datetime.now(timezone.utc).isoformat()}",
            asset_id=asset_id,
            signer_id=args.identity_id,
            assertion_type="edited",
            payload={"op": args.op, "parents": args.parent_ids},
            created_at=datetime.now(timezone.utc),
            signature="",
        )
        assertion.signature = sign(private_key, assertion.signable_dict())
        bundle.add_assertion(assertion)

        bundle.log.submit(manifest, "manifest")
        bundle.log.submit(assertion, "assertion")
        save_bundle(bundle, bundle_path)
        logger.info("Asset %s (edit of %s) recorded.", asset_id, ", ".join(args.parent_ids))
        print(f"Asset {asset_id} (edit of {', '.join(args.parent_ids)}) recorded in bundle.")

    elif args.command == "verify":
        file_path = Path(args.file)
        if not file_path.exists():
            logger.error("File %s not found.", args.file)
            print(f"Error: File {args.file} not found.")
            return

        content = _read_file_safe(file_path)
        result = verify_provenance(content, bundle)
        print(result)

    elif args.command == "log-status":
        if not bundle.log.entries:
            print("Transparency log is empty.")
        else:
            print(f"Log entries: {len(bundle.log.entries)}")
            print(f"Root hash: {bundle.log.root_hash()}")
            print(f"All proofs valid: {bundle.log.verify_all()}")
            for entry in bundle.log.entries:
                print(f"  [{entry.log_index}] {entry.object_type}: {entry.object_hash[:16]}...")

    elif args.command == "serve":
        from .http_server import run_server

        run_server(host=args.host, port=args.port, db_path=args.db, server_key_hex=args.key)

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
