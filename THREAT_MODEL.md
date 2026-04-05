# PRC Threat Model

## Overview

This document describes the threat model for the Provenance Protocol (PRC). It identifies attack vectors, their impact, and mitigations.

## Trust Assumptions

1. **The protocol does not prove truth** — it only proves that specific bytes were signed by specific keys at specific times.
2. **Identity trust is external** — the protocol verifies signatures, not whether an identity is trustworthy.
3. **Transparency log integrity** depends on the log server not being compromised and signed tree heads being gossiped.

## Attack Vectors

### 1. Key Compromise

**Threat:** An attacker obtains a private key and signs fraudulent assertions.

**Impact:** Complete provenance chain forgery for that identity.

**Mitigations:**
- Identity expiration dates (`expires_at` field)
- Key rotation support
- Structured logging of all signing operations
- `verify_strict()` for detailed error reporting
- HSM/KMS integration for hardware-protected keys

**Detection:** Monitor for unusual assertion patterns; cross-reference with log timestamps.

### 2. Log Server Compromise

**Threat:** An attacker modifies the transparency log database to delete or alter entries.

**Impact:** Silent rewriting of provenance history.

**Mitigations:**
- Signed tree heads (STH) — each tree state is cryptographically signed by the server
- Merkle tree inclusion proofs — clients can verify any entry is in the tree
- STH gossip protocol (future) — multiple independent log servers cross-verify tree heads
- WAL mode with `synchronous=FULL` for crash safety

**Detection:** Clients verify inclusion proofs against published STHs.

### 3. Replay Attack

**Threat:** An attacker re-signs a valid assertion with a different timestamp or re-submits old entries.

**Impact:** Duplicate or out-of-order provenance records.

**Mitigations:**
- Assertion IDs should be unique (UUIDs recommended)
- Temporal ordering checks during verification
- Log entries are append-only with monotonically increasing indices

**Detection:** Verification warnings for backdated assertions.

### 4. Content Substitution

**Threat:** An attacker replaces file content but keeps the same manifest.

**Impact:** Content hash mismatch — detected immediately.

**Mitigations:**
- Content is identified by SHA-256 hash
- Verification always re-hashes content and compares to manifest

**Detection:** `verify_provenance()` returns `verified=False` with "Content hash mismatch".

### 5. Identity Spoofing

**Threat:** An attacker creates a fake identity with a different public key but same ID.

**Impact:** Confusion about which key belongs to which identity.

**Mitigations:**
- IdentityDocument self-signing (future)
- Issuer field for delegated identities
- Identity registry with uniqueness constraints

**Detection:** Cross-reference identity registry; verify identity signatures.

### 6. Denial of Service

**Threat:** An attacker floods the log server with entries, causing O(N²) Merkle tree rebuilds.

**Impact:** Server CPU exhaustion.

**Mitigations:**
- Rate limiting on HTTP API (configurable, default 60 req/min)
- Incremental Merkle tree with cached root hash
- File size limits (500MB default)
- API key authentication for write operations

### 7. Memory Exposure

**Threat:** Private key material lingers in memory after use.

**Impact:** Key extraction from memory dumps or swap files.

**Mitigations:**
- `secure_zero()` function overwrites key buffers
- Keys are read from environment variables or files, never CLI args
- `KeyProvider.destroy()` clears key material

### 8. Timing Attack

**Threat:** An attacker measures signature verification time to extract key information.

**Impact:** Partial key recovery.

**Mitigations:**
- `constant_time_compare()` for any byte comparisons
- Ed25519 is inherently constant-time in the `cryptography` library

### 9. Man-in-the-Middle

**Threat:** An attacker intercepts and modifies provenance bundles in transit.

**Impact:** Tampered provenance data.

**Mitigations:**
- All data is cryptographically signed
- Verification is local — no network required
- HTTPS for server communication

**Detection:** Signature verification fails.

### 10. GDPR / Right to Be Forgotten

**Threat:** Personal data embedded in assertions cannot be deleted from the append-only log.

**Impact:** Legal non-compliance.

**Mitigations:**
- Minimize personal data in assertion payloads
- Use pseudonymous identifiers
- Log redaction policy (future)

## Security Boundaries

| Boundary | Protection |
|----------|-----------|
| Content integrity | SHA-256 hash |
| Claim authenticity | Ed25519 signatures |
| Log integrity | Merkle tree + signed tree heads |
| Key storage | File permissions, env vars, HSM/KMS |
| Network | HTTPS, signature verification |
| Memory | Zero-on-destroy, no CLI args |

## Recommendations for Production

1. **Run multiple independent log servers** and gossip STHs between them
2. **Use HSM-backed keys** for identity signing
3. **Set identity expiration dates** and rotate keys regularly
4. **Monitor verification failure rates** via Prometheus metrics
5. **Audit log access** with structured logging
6. **Never store private keys in version control**
7. **Use API keys** for all write operations to the log server
