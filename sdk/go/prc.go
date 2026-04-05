// Package prc provides Go types and utilities for the Provenance Protocol.
package prc

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

// IdentityType represents the type of identity.
type IdentityType string

const (
	IdentityPerson   IdentityType = "person"
	IdentityOrg      IdentityType = "org"
	IdentityDevice   IdentityType = "device"
	IdentitySoftware IdentityType = "software"
)

// IdentityDocument represents an actor that can sign claims.
type IdentityDocument struct {
	ID        string       `json:"id"`
	PublicKey string       `json:"public_key"`
	Type      IdentityType `json:"type"`
	Issuer    *string      `json:"issuer,omitempty"`
	CreatedAt time.Time    `json:"created_at"`
	ExpiresAt *time.Time   `json:"expires_at,omitempty"`
}

// AssetManifest represents one piece of content.
type AssetManifest struct {
	AssetID        string    `json:"asset_id"`
	ContentHash    string    `json:"content_hash"`
	MediaType      string    `json:"media_type"`
	CreatedAt      time.Time `json:"created_at"`
	CreatorID      string    `json:"creator_id"`
	ParentAssetIDs []string  `json:"parent_asset_ids,omitempty"`
	MetadataHash   *string   `json:"metadata_hash,omitempty"`
}

// AssertionType represents standard assertion types.
type AssertionType string

const (
	AssertionCreated         AssertionType = "created"
	AssertionCapturedByDevice AssertionType = "captured_by_device"
	AssertionGeneratedByModel AssertionType = "generated_by_model"
	AssertionEdited          AssertionType = "edited"
	AssertionTranscoded      AssertionType = "transcoded"
	AssertionPublished       AssertionType = "published"
	AssertionReviewed        AssertionType = "reviewed"
)

// Assertion is a signed statement about an asset.
type Assertion struct {
	AssertionID   string                 `json:"assertion_id"`
	AssetID       string                 `json:"asset_id"`
	SignerID      string                 `json:"signer_id"`
	AssertionType string                 `json:"assertion_type"`
	Payload       map[string]interface{} `json:"payload"`
	CreatedAt     time.Time              `json:"created_at"`
	Signature     string                 `json:"signature"`
}

// TransparencyRecord is an append-only public log entry.
type TransparencyRecord struct {
	LogIndex         int                    `json:"log_index"`
	ObjectHash       string                 `json:"object_hash"`
	ObjectType       string                 `json:"object_type"`
	Timestamp        time.Time              `json:"timestamp"`
	InclusionProof   map[string]interface{} `json:"inclusion_proof,omitempty"`
}

// ProvenanceBundle is a collection of PRC objects.
type ProvenanceBundle struct {
	Identities map[string]IdentityDocument  `json:"identities"`
	Manifests  map[string]AssetManifest     `json:"manifests"`
	Assertions map[string][]Assertion       `json:"assertions"`
}

// ContentHash computes SHA-256 hash of data.
func ContentHash(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}

// StreamHash computes SHA-256 hash of a file without loading it entirely.
func StreamHash(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Sign signs data with an Ed25519 private key.
func Sign(privateKey ed25519.PrivateKey, data []byte) string {
	sig := ed25519.Sign(privateKey, data)
	return hex.EncodeToString(sig)
}

// Verify verifies an Ed25519 signature.
func Verify(publicKey ed25519.PublicKey, data []byte, sigHex string) bool {
	sig, err := hex.DecodeString(sigHex)
	if err != nil {
		return false
	}
	return ed25519.Verify(publicKey, data, sig)
}

// VerificationResult is the output of provenance verification.
type VerificationResult struct {
	Verified          bool      `json:"verified"`
	Origin            string    `json:"origin"`
	Edited            int       `json:"edited"`
	ChainCompleteness string    `json:"chain_completeness"`
	Message           string    `json:"message,omitempty"`
}

// VerifyProvenance verifies the provenance of content against a bundle.
func VerifyProvenance(content []byte, bundle *ProvenanceBundle) *VerificationResult {
	contentHash := ContentHash(content)

	var manifest *AssetManifest
	for _, m := range bundle.Manifests {
		if m.ContentHash == contentHash {
			manifest = &m
			break
		}
	}
	if manifest == nil {
		return &VerificationResult{Verified: false, Message: "No matching AssetManifest found"}
	}

	if manifest.ContentHash != contentHash {
		return &VerificationResult{Verified: false, Message: "Content hash mismatch"}
	}

	originIdentity := "Unknown"
	editCount := 0
	visited := make(map[string]bool)
	currentID := manifest.AssetID

	for currentID != "" {
		if visited[currentID] {
			break
		}
		visited[currentID] = true

		m, ok := bundle.Manifests[currentID]
		if !ok {
			return &VerificationResult{
				Verified:          true,
				Origin:            originIdentity,
				Edited:            editCount,
				ChainCompleteness: "Partial",
				Message:           fmt.Sprintf("Missing manifest for %s", currentID),
			}
		}

		for _, assertion := range bundle.Assertions[currentID] {
			identity, ok := bundle.Identities[assertion.SignerID]
			if !ok {
				return &VerificationResult{
					Verified:          true,
					Origin:            originIdentity,
					Edited:            editCount,
					ChainCompleteness: "Partial",
					Message:           fmt.Sprintf("Signer %s not found", assertion.SignerID),
				}
			}

			pubKeyBytes, _ := hex.DecodeString(identity.PublicKey)
			sigBytes, _ := hex.DecodeString(assertion.Signature)
			dataBytes, _ := json.Marshal(assertion)

			if !ed25519.Verify(ed25519.PublicKey(pubKeyBytes), dataBytes, sigBytes) {
				return &VerificationResult{
					Verified:          false,
					Origin:            originIdentity,
					Edited:            editCount,
					ChainCompleteness: "Broken",
					Message:           fmt.Sprintf("Invalid signature on %s", assertion.AssertionID),
				}
			}

			switch assertion.AssertionType {
			case "created", "captured_by_device", "generated_by_model":
				originIdentity = fmt.Sprintf("%s: %s", identity.Type, identity.ID)
			case "edited":
				editCount++
			}
		}

		if len(m.ParentAssetIDs) > 0 {
			currentID = m.ParentAssetIDs[0]
		} else {
			currentID = ""
		}
	}

	return &VerificationResult{
		Verified:          true,
		Origin:            originIdentity,
		Edited:            editCount,
		ChainCompleteness: "Full",
		Message:           "All signatures verified",
	}
}
