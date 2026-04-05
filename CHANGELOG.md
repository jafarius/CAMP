# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.3.0] - 2026-04-06

### Added
- Networked log server with SQLite persistence and signed tree heads
- HTTP REST API with auth, rate limiting, and health endpoints
- Prometheus metrics for verifications, assertions, and log operations
- Streaming file hashing (no full file load into memory)
- Memory-safe key management with `secure_zero()` and constant-time comparison
- HSM/KMS abstraction via `KeyProvider` interface
- Media type detection from file magic bytes
- C2PA compatibility layer for industry interoperability
- Batch submission for multiple log entries in one transaction
- Identity expiration checking during verification
- Temporal ordering validation (detects backdated assertions)
- `verify_strict()` with detailed error reporting
- Hypothesis fuzzing tests for canonical encoding, signatures, and Merkle proofs
- Performance benchmarks for all core operations
- Threat model document
- Go SDK (`sdk/go/`)
- TypeScript SDK (`sdk/typescript/`)
- Rust SDK (`sdk/rust/`)

### Changed
- Merkle tree now RFC 6962 compliant (odd leaves promoted, not duplicated)
- `AssetManifest.parent_asset_id` → `parent_asset_ids` (list for multi-parent)
- Private keys read from env var or file, never CLI arguments
- Canonical encoding uses sorted keys and deterministic UTC datetime
- `Assertion.assertion_type` validated against known enum values

### Fixed
- O(N²) Merkle tree rebuild replaced with incremental updates
- Assertion ID collision (now uses ISO timestamp format)
- Broad exception swallowing in crypto verify
- Direct access to private `_leaf_hashes` attribute
- `bundle.json` schema mismatch

### Security
- Deleted committed `private_key.hex` from repository
- Added `.gitignore` for key files
- File size limit (500MB) to prevent OOM
- Rate limiting on HTTP API
- API key authentication for write operations

## [0.2.0] - 2026-04-05

### Added
- Transparency log with Merkle tree inclusion proofs
- Full DAG traversal verification
- Bundle serialization/deserialization
- CLI with transparency log support
- 53 comprehensive tests

### Changed
- Canonical encoding: sorted keys, deterministic datetime
- Verification: proper chain status (Full/Partial/Broken)
- Multi-parent asset support

## [0.1.0] - 2026-04-04

### Added
- Initial implementation of PRC protocol
- Core objects: Identity, Manifest, Assertion, TransparencyRecord
- Ed25519 signing/verification
- Basic CLI
