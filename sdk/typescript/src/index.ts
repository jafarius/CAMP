/**
 * TypeScript SDK for the Provenance Protocol (PRC).
 *
 * Provides types, hashing, signing, and verification
 * for content provenance in browser and Node.js environments.
 */

import * as ed25519 from "@noble/ed25519";

// ── Core Types ──────────────────────────────────────────────

export type IdentityType = "person" | "org" | "device" | "software";

export interface IdentityDocument {
  id: string;
  public_key: string;
  type: IdentityType;
  issuer?: string;
  created_at: string;
  expires_at?: string;
}

export interface AssetManifest {
  asset_id: string;
  content_hash: string;
  media_type: string;
  created_at: string;
  creator_id: string;
  parent_asset_ids?: string[];
  metadata_hash?: string;
}

export type AssertionType =
  | "created"
  | "captured_by_device"
  | "generated_by_model"
  | "edited"
  | "transcoded"
  | "published"
  | "reviewed";

export interface Assertion {
  assertion_id: string;
  asset_id: string;
  signer_id: string;
  assertion_type: AssertionType | string;
  payload: Record<string, unknown>;
  created_at: string;
  signature: string;
}

export interface TransparencyRecord {
  log_index: number;
  object_hash: string;
  object_type: string;
  timestamp: string;
  inclusion_proof?: Record<string, unknown>;
}

export interface ProvenanceBundle {
  identities: Record<string, IdentityDocument>;
  manifests: Record<string, AssetManifest>;
  assertions: Record<string, Assertion[]>;
}

export interface VerificationResult {
  verified: boolean;
  origin: string;
  edited: number;
  chain_completeness: "Full" | "Partial" | "Broken";
  message?: string;
}

// ── Crypto ──────────────────────────────────────────────────

/** Compute SHA-256 hash of bytes, returned as hex string. */
export async function contentHash(data: Uint8Array): Promise<string> {
  const buf = await crypto.subtle.digest("SHA-256", data);
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/** Compute SHA-256 hash of a file (browser File API). */
export async function hashFile(file: File): Promise<string> {
  const buf = await file.arrayBuffer();
  return contentHash(new Uint8Array(buf));
}

/** Sign canonical JSON bytes with an Ed25519 private key (hex). */
export async function sign(
  privateKeyHex: string,
  data: Record<string, unknown>
): Promise<string> {
  const msg = canonicalJson(data);
  const sig = await ed25519.sign(msg, hexToBytes(privateKeyHex));
  return bytesToHex(sig);
}

/** Verify an Ed25519 signature. */
export async function verify(
  publicKeyHex: string,
  data: Record<string, unknown>,
  signatureHex: string
): Promise<boolean> {
  try {
    const msg = canonicalJson(data);
    return ed25519.verify(
      hexToBytes(signatureHex),
      msg,
      hexToBytes(publicKeyHex)
    );
  } catch {
    return false;
  }
}

/** Generate a new Ed25519 key pair. Returns { privateKey, publicKey } as hex. */
export async function generateKeyPair(): Promise<{
  privateKey: string;
  publicKey: string;
}> {
  const privateKey = ed25519.utils.randomPrivateKey();
  const publicKey = await ed25519.getPublicKey(privateKey);
  return {
    privateKey: bytesToHex(privateKey),
    publicKey: bytesToHex(publicKey),
  };
}

// ── Verification ────────────────────────────────────────────

/** Verify the provenance of content against a bundle. */
export async function verifyProvenance(
  content: Uint8Array,
  bundle: ProvenanceBundle
): Promise<VerificationResult> {
  const contentHashValue = await contentHash(content);

  let manifest: AssetManifest | undefined;
  for (const m of Object.values(bundle.manifests)) {
    if (m.content_hash === contentHashValue) {
      manifest = m;
      break;
    }
  }
  if (!manifest) {
    return {
      verified: false,
      origin: "Unknown",
      edited: 0,
      chain_completeness: "Broken",
      message: "No matching AssetManifest found",
    };
  }

  if (manifest.content_hash !== contentHashValue) {
    return {
      verified: false,
      origin: "Unknown",
      edited: 0,
      chain_completeness: "Broken",
      message: "Content hash mismatch",
    };
  }

  let originIdentity = "Unknown";
  let editCount = 0;
  const visited = new Set<string>();
  let currentId: string | undefined = manifest.asset_id;

  while (currentId) {
    if (visited.has(currentId)) break;
    visited.add(currentId);

    const m = bundle.manifests[currentId];
    if (!m) {
      return {
        verified: true,
        origin: originIdentity,
        edited: editCount,
        chain_completeness: "Partial",
        message: `Missing manifest for ${currentId}`,
      };
    }

    const assertions = bundle.assertions[currentId] || [];
    for (const assertion of assertions) {
      const signer = bundle.identities[assertion.signer_id];
      if (!signer) {
        return {
          verified: true,
          origin: originIdentity,
          edited: editCount,
          chain_completeness: "Partial",
          message: `Signer ${assertion.signer_id} not found`,
        };
      }

      const valid = await verify(
        signer.public_key,
        assertion as Record<string, unknown>,
        assertion.signature
      );
      if (!valid) {
        return {
          verified: false,
          origin: originIdentity,
          edited: editCount,
          chain_completeness: "Broken",
          message: `Invalid signature on ${assertion.assertion_id}`,
        };
      }

      if (
        ["created", "captured_by_device", "generated_by_model"].includes(
          assertion.assertion_type
        )
      ) {
        originIdentity = `${signer.type}: ${signer.id}`;
      } else if (assertion.assertion_type === "edited") {
        editCount++;
      }
    }

    currentId = m.parent_asset_ids?.[0];
  }

  return {
    verified: true,
    origin: originIdentity,
    edited: editCount,
    chain_completeness: "Full",
    message: "All signatures verified",
  };
}

// ── Helpers ─────────────────────────────────────────────────

/** Canonical JSON: sorted keys, no whitespace. */
function canonicalJson(obj: Record<string, unknown>): Uint8Array {
  const sorted = sortKeys(obj);
  return new TextEncoder().encode(JSON.stringify(sorted));
}

function sortKeys(obj: Record<string, unknown>): Record<string, unknown> {
  const result: Record<string, unknown> = {};
  for (const key of Object.keys(obj).sort()) {
    const val = obj[key];
    if (val === null || val === undefined) continue;
    if (typeof val === "object" && !Array.isArray(val)) {
      result[key] = sortKeys(val as Record<string, unknown>);
    } else {
      result[key] = val;
    }
  }
  return result;
}

function hexToBytes(hex: string): Uint8Array {
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < hex.length; i += 2) {
    bytes[i / 2] = parseInt(hex.slice(i, i + 2), 16);
  }
  return bytes;
}

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}
