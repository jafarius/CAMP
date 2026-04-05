/// Rust SDK for the Provenance Protocol (PRC).
///
/// Provides types, hashing, signing, and verification
/// for content provenance.

use ed25519_dalek::{SigningKey, VerifyingKey, Signature, Signer, Verifier};
use sha2::{Sha256, Digest};
use serde::{Serialize, Deserialize};
use thiserror::Error;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;

#[derive(Error, Debug)]
pub enum PrcError {
    #[error("Invalid hex: {0}")]
    InvalidHex(String),
    #[error("Signature verification failed")]
    VerificationFailed,
    #[error("Content hash mismatch")]
    HashMismatch,
    #[error("No matching manifest found")]
    NoManifest,
    #[error("Missing manifest for asset: {0}")]
    MissingManifest(String),
    #[error("Signer not found: {0}")]
    MissingSigner(String),
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdentityType {
    Person,
    Org,
    Device,
    Software,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityDocument {
    pub id: String,
    pub public_key: String,
    #[serde(rename = "type")]
    pub identity_type: IdentityType,
    pub issuer: Option<String>,
    pub created_at: String,
    pub expires_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AssetManifest {
    pub asset_id: String,
    pub content_hash: String,
    pub media_type: String,
    pub created_at: String,
    pub creator_id: String,
    pub parent_asset_ids: Option<Vec<String>>,
    pub metadata_hash: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Assertion {
    pub assertion_id: String,
    pub asset_id: String,
    pub signer_id: String,
    pub assertion_type: String,
    pub payload: serde_json::Value,
    pub created_at: String,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransparencyRecord {
    pub log_index: u64,
    pub object_hash: String,
    pub object_type: String,
    pub timestamp: String,
    pub inclusion_proof: Option<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProvenanceBundle {
    pub identities: HashMap<String, IdentityDocument>,
    pub manifests: HashMap<String, AssetManifest>,
    pub assertions: HashMap<String, Vec<Assertion>>,
}

#[derive(Debug, Clone)]
pub struct VerificationResult {
    pub verified: bool,
    pub origin: String,
    pub edited: usize,
    pub chain_completeness: String,
    pub message: Option<String>,
}

/// Compute SHA-256 hash of bytes, returned as hex string.
pub fn content_hash(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Compute SHA-256 hash of a file without loading it entirely into memory.
pub fn stream_hash(path: &str) -> Result<String, PrcError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 8 * 1024 * 1024];
    loop {
        let n = file.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        hasher.update(&buffer[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Sign canonical JSON bytes with an Ed25519 private key (hex).
pub fn sign(private_key_hex: &str, data: &serde_json::Value) -> Result<String, PrcError> {
    let key_bytes = hex::decode(private_key_hex)
        .map_err(|e| PrcError::InvalidHex(e.to_string()))?;
    let signing_key = SigningKey::from_bytes(
        &key_bytes.try_into().map_err(|_| PrcError::InvalidHex("wrong length".into()))?
    );
    let msg = canonical_json(data);
    let signature: Signature = signing_key.sign(&msg);
    Ok(hex::encode(signature.to_bytes()))
}

/// Verify an Ed25519 signature.
pub fn verify(
    public_key_hex: &str,
    data: &serde_json::Value,
    signature_hex: &str,
) -> Result<bool, PrcError> {
    let pk_bytes = hex::decode(public_key_hex)
        .map_err(|e| PrcError::InvalidHex(e.to_string()))?;
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| PrcError::InvalidHex(e.to_string()))?;

    let verifying_key = VerifyingKey::from_bytes(
        &pk_bytes.try_into().map_err(|_| PrcError::InvalidHex("wrong length".into()))?
    ).map_err(|_| PrcError::InvalidHex("invalid public key".into()))?;

    let signature = Signature::from_bytes(
        &sig_bytes.try_into().map_err(|_| PrcError::InvalidHex("wrong length".into()))?
    );

    let msg = canonical_json(data);
    Ok(verifying_key.verify(&msg, &signature).is_ok())
}

/// Generate a new Ed25519 key pair.
pub fn generate_key_pair() -> (String, String) {
    use rand::rngs::OsRng;
    let signing_key = SigningKey::generate(&mut OsRng);
    let verifying_key = signing_key.verifying_key();
    (
        hex::encode(signing_key.to_bytes()),
        hex::encode(verifying_key.to_bytes()),
    )
}

/// Verify the provenance of content against a bundle.
pub fn verify_provenance(content: &[u8], bundle: &ProvenanceBundle) -> VerificationResult {
    let content_hash_value = content_hash(content);

    let manifest = bundle.manifests.values()
        .find(|m| m.content_hash == content_hash_value);

    let manifest = match manifest {
        Some(m) => m,
        None => return VerificationResult {
            verified: false,
            origin: "Unknown".into(),
            edited: 0,
            chain_completeness: "Broken".into(),
            message: Some("No matching AssetManifest found".into()),
        },
    };

    if manifest.content_hash != content_hash_value {
        return VerificationResult {
            verified: false,
            origin: "Unknown".into(),
            edited: 0,
            chain_completeness: "Broken".into(),
            message: Some("Content hash mismatch".into()),
        };
    }

    let mut origin_identity = String::from("Unknown");
    let mut edit_count: usize = 0;
    let mut visited = std::collections::HashSet::new();
    let mut current_id = Some(manifest.asset_id.clone());

    while let Some(id) = current_id {
        if visited.contains(&id) {
            break;
        }
        visited.insert(id.clone());

        let m = match bundle.manifests.get(&id) {
            Some(m) => m,
            None => return VerificationResult {
                verified: true,
                origin: origin_identity,
                edited: edit_count,
                chain_completeness: "Partial".into(),
                message: Some(format!("Missing manifest for {}", id)),
            },
        };

        if let Some(assertions) = bundle.assertions.get(&id) {
            for assertion in assertions {
                let signer = match bundle.identities.get(&assertion.signer_id) {
                    Some(s) => s,
                    None => return VerificationResult {
                        verified: true,
                        origin: origin_identity.clone(),
                        edited: edit_count,
                        chain_completeness: "Partial".into(),
                        message: Some(format!("Signer {} not found", assertion.signer_id)),
                    },
                };

                let assertion_json = serde_json::to_value(assertion).unwrap();
                let valid = verify(&signer.public_key, &assertion_json, &assertion.signature)
                    .unwrap_or(false);

                if !valid {
                    return VerificationResult {
                        verified: false,
                        origin: origin_identity,
                        edited: edit_count,
                        chain_completeness: "Broken".into(),
                        message: Some(format!("Invalid signature on {}", assertion.assertion_id)),
                    };
                }

                match assertion.assertion_type.as_str() {
                    "created" | "captured_by_device" | "generated_by_model" => {
                        origin_identity = format!("{}: {}", 
                            match &signer.identity_type {
                                IdentityType::Person => "person",
                                IdentityType::Org => "org",
                                IdentityType::Device => "device",
                                IdentityType::Software => "software",
                            },
                            signer.id
                        );
                    }
                    "edited" => edit_count += 1,
                    _ => {}
                }
            }
        }

        current_id = m.parent_asset_ids.as_ref().and_then(|ids| ids.first().cloned());
    }

    VerificationResult {
        verified: true,
        origin: origin_identity,
        edited: edit_count,
        chain_completeness: "Full".into(),
        message: Some("All signatures verified".into()),
    }
}

/// Canonical JSON: sorted keys, no whitespace.
fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
    match value {
        serde_json::Value::Object(map) => {
            let mut sorted: Vec<_> = map.iter().collect();
            sorted.sort_by_key(|(k, _)| *k);
            let mut result = String::from("{");
            let mut first = true;
            for (k, v) in sorted {
                if !first {
                    result.push(',');
                }
                first = false;
                result.push_str(&serde_json::to_string(k).unwrap());
                result.push(':');
                result.push_str(&String::from_utf8(canonical_json(v)).unwrap());
            }
            result.push('}');
            result.into_bytes()
        }
        serde_json::Value::Array(arr) => {
            let items: Vec<_> = arr.iter().map(canonical_json).collect();
            let mut result = String::from("[");
            let mut first = true;
            for item in items {
                if !first {
                    result.push(',');
                }
                first = false;
                result.push_str(&String::from_utf8(item).unwrap());
            }
            result.push(']');
            result.into_bytes()
        }
        _ => serde_json::to_vec(value).unwrap(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_content_hash() {
        let h = content_hash(b"hello");
        assert_eq!(h.len(), 64);
    }

    #[test]
    fn test_sign_verify() {
        let (sk, pk) = generate_key_pair();
        let data = serde_json::json!({"test": "data"});
        let sig = sign(&sk, &data).unwrap();
        assert!(verify(&pk, &data, &sig).unwrap());
    }

    #[test]
    fn test_verify_tampered() {
        let (sk, pk) = generate_key_pair();
        let data = serde_json::json!({"test": "data"});
        let sig = sign(&sk, &data).unwrap();
        let tampered = serde_json::json!({"test": "tampered"});
        assert!(!verify(&pk, &tampered, &sig).unwrap());
    }

    #[test]
    fn test_verify_provenance() {
        let (sk, pk) = generate_key_pair();
        let identity = IdentityDocument {
            id: "test".into(),
            public_key: pk,
            identity_type: IdentityType::Person,
            issuer: None,
            created_at: "2025-01-01T00:00:00Z".into(),
            expires_at: None,
        };

        let content = b"test data";
        let hash = content_hash(content);
        let manifest = AssetManifest {
            asset_id: "asset_1".into(),
            content_hash: hash.clone(),
            media_type: "text/plain".into(),
            created_at: "2025-01-01T00:00:00Z".into(),
            creator_id: "test".into(),
            parent_asset_ids: None,
            metadata_hash: None,
        };

        let assertion_data = serde_json::json!({
            "assertion_id": "a1",
            "asset_id": "asset_1",
            "signer_id": "test",
            "assertion_type": "created",
            "payload": {},
            "created_at": "2025-01-01T00:00:00Z",
        });
        let sig = sign(&sk, &assertion_data).unwrap();
        let assertion = Assertion {
            assertion_id: "a1".into(),
            asset_id: "asset_1".into(),
            signer_id: "test".into(),
            assertion_type: "created".into(),
            payload: serde_json::json!({}),
            created_at: "2025-01-01T00:00:00Z".into(),
            signature: sig,
        };

        let mut bundle = ProvenanceBundle {
            identities: HashMap::new(),
            manifests: HashMap::new(),
            assertions: HashMap::new(),
        };
        bundle.identities.insert("test".into(), identity);
        bundle.manifests.insert("asset_1".into(), manifest);
        bundle.assertions.insert("asset_1".into(), vec![assertion]);

        let result = verify_provenance(content, &bundle);
        assert!(result.verified);
        assert_eq!(result.chain_completeness, "Full");
    }
}
