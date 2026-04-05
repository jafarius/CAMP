# PRC: Provenance Protocol

A minimal protocol for verifiable content provenance.

## What It Does

PRC lets anyone verify:

- **Who** first produced a piece of content
- **Whether** it was modified
- **What tool/device** asserted about its origin
- **The chain of custody** after creation

Not "truth." Not "good." Just provenance.

## Core Objects

1. **Identity Document** — Represents an actor (person, org, device, software) that can sign claims.
2. **Asset Manifest** — The canonical record for a piece of content, identified by its cryptographic hash.
3. **Assertion** — A signed statement about an asset (e.g., created, captured, edited, published).
4. **Transparency Record** — An append-only public log entry with Merkle tree inclusion proofs to prevent rewriting history.

## Features

- **Content identified by hash**: SHA-256 over canonical CBOR bytes.
- **Signed Claims**: Every assertion is signed using Ed25519.
- **Immutable Provenance**: Edits create new assets linked to their parents (DAG).
- **Canonical Serialization**: Deterministic encoding with sorted keys and UTC datetime normalization.
- **Transparency Log**: Merkle tree inclusion proofs (RFC 6962) prevent silent deletion.
- **Local Verification**: Verify the entire chain of custody offline.
- **Identity Expiration**: Identities can have expiration dates, checked during verification.
- **Temporal Ordering**: Detects backdated or out-of-order assertions.

## Trust Model

The protocol does **not** prove content is true. It only proves:

- This exact file was signed by this key
- This key belonged to this device/org at that time
- This asset descends from these parent assets

Trust comes from:
1. Trusted issuers of identities
2. Trusted hardware/software signing roots
3. Transparency log integrity

## What It Does NOT Do

- Judge content truthfulness
- Detect AI-generated content
- Score reputation
- Require watermarking
- Use blockchain tokens
- Enforce platform policies

Those are layers above the protocol.

## Installation

```bash
# From source
pip install -e .

# With dev and server dependencies
pip install -e ".[dev,server]"
```

## CLI Usage

After installing, the `prc` command is available:

```bash
# 1. Create an identity
prc init-identity "Camera_1" --type device

# 2. Capture a file
export PRC_PRIVATE_KEY=$(cat private_key.hex)
prc capture photo.jpg "Camera_1" "$PRC_PRIVATE_KEY" --asset-id "asset_root"

# 3. Record an edit
prc edit edited.jpg "asset_root" "Editor_1" "$PRC_PRIVATE_KEY" --op crop

# 4. Verify provenance
prc verify edited.jpg

# 5. Start the networked log server
prc serve --port 8080 --db prc_log.db
```

### Key Management

Private keys are read in this priority:
1. `PRC_PRIVATE_KEY` environment variable
2. File path (if the argument points to an existing file)
3. Raw 64-character hex string

Never pass keys as CLI arguments — they are visible in process listings.

## Transparency Log Server

The PRC server provides a networked, append-only log with SQLite persistence.

- **REST API**: Register identities, manifests, and assertions via HTTP.
- **Signed Tree Heads (STH)**: Every log state is cryptographically signed.
- **Inclusion Proofs**: Clients can verify any entry's presence in the Merkle tree.
- **Monitoring**: Built-in Prometheus metrics at `/metrics`.

### Starting the Server
```bash
prc serve --host 0.0.0.0 --port 8080 --db log.db
```

## SDKs

PRC includes official SDKs for major languages in the `sdk/` directory:

- **Go**: `sdk/go/` — High-performance implementation for backend services.
- **TypeScript**: `sdk/typescript/` — For web-based verification and browser integration.
- **Rust**: `sdk/rust/` — Zero-cost abstractions for embedded systems and CLI tools.
- **Python**: Core implementation and reference SDK.

## Project Structure

| File | Purpose |
|------|---------|
| `src/prc/models.py` | Pydantic schemas for Identity, Manifest, Assertion, Log Record |
| `src/prc/crypto.py` | Ed25519 signing/verification, SHA-256 hashing |
| `src/prc/server.py` | Log server with SQLite persistence and STH signing |
| `src/prc/http_server.py` | HTTP REST API and metrics handler |
| `src/prc/protocol.py` | DAG traversal, signature verification, chain analysis |
| `src/prc/key_management.py` | Secure key destruction and memory-safe providers |
| `src/prc/cli.py` | Command-line interface |
| `tests/` | 70+ tests covering core, server, and fuzzing |

## Cryptographic Primitives

| Primitive | Algorithm |
|-----------|-----------|
| Hash | SHA-256 |
| Signatures | Ed25519 |
| Canonical encoding | CBOR (canonical=True) |
| Inclusion proofs | Merkle tree (RFC 6962) |

## Development

```bash
# Run tests
pytest tests/ -v

# Run with coverage (requires pytest-cov)
pytest --cov=prc tests/

# Performance benchmarks
python -m pytest tests/benchmarks.py
```

## License

Apache 2.0 — see [LICENSE](LICENSE).
