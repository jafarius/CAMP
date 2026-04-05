"""C2PA compatibility layer: map PRC objects to/from C2PA manifest assertions."""

import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from prc.models import IdentityDocument, AssetManifest, Assertion, TransparencyRecord


def prc_assertion_to_c2pa(assertion: Assertion) -> Dict[str, Any]:
    """Convert a PRC Assertion to a C2PA Manifest Assertion format."""
    c2pa_action = {
        "created": "c2pa.created",
        "captured_by_device": "c2pa.captured",
        "generated_by_model": "c2pa.created",
        "edited": "c2pa.modified",
        "transcoded": "c2pa.transcoded",
        "published": "c2pa.published",
        "reviewed": "c2pa.reviewed",
    }.get(assertion.assertion_type, "c2pa.modified")

    result = {
        "@context": ["https://www.w3.org/2018/credentials/v1"],
        "type": ["AssertionSchema"],
        "action": c2pa_action,
        "instanceId": assertion.assertion_id,
        "parameters": assertion.payload,
        "date": assertion.created_at.isoformat(),
        "signature": assertion.signature,
    }

    if assertion.assertion_type == "captured_by_device":
        result["device"] = assertion.payload.get("device_id")
    elif assertion.assertion_type == "generated_by_model":
        result["model"] = assertion.payload.get("model_name")
        result["model_version"] = assertion.payload.get("model_version")
    elif assertion.assertion_type == "edited":
        result["operation"] = assertion.payload.get("op")
        result["source"] = assertion.payload.get("parents", assertion.payload.get("source"))

    return result


def c2pa_to_prc_assertion(c2pa: Dict[str, Any], asset_id: str, signer_id: str) -> Assertion:
    """Convert a C2PA Manifest Assertion to a PRC Assertion."""
    action = c2pa.get("action", "c2pa.modified")
    c2pa_to_prc_type = {
        "c2pa.created": "created",
        "c2pa.captured": "captured_by_device",
        "c2pa.modified": "edited",
        "c2pa.transcoded": "transcoded",
        "c2pa.published": "published",
        "c2pa.reviewed": "reviewed",
    }
    assertion_type = c2pa_to_prc_type.get(action, "edited")

    payload = c2pa.get("parameters", {})
    if "device" in c2pa:
        payload["device_id"] = c2pa["device"]
    if "model" in c2pa:
        payload["model_name"] = c2pa["model"]
    if "model_version" in c2pa:
        payload["model_version"] = c2pa["model_version"]
    if "operation" in c2pa:
        payload["op"] = c2pa["operation"]
    if "source" in c2pa:
        source = c2pa["source"]
        payload["parents"] = source if isinstance(source, list) else [source]

    date_str = c2pa.get("date", datetime.now(timezone.utc).isoformat())
    try:
        created_at = datetime.fromisoformat(date_str)
    except ValueError:
        created_at = datetime.now(timezone.utc)

    return Assertion(
        assertion_id=c2pa.get(
            "instanceId",
            f"assert_{hashlib.sha256(json.dumps(c2pa, sort_keys=True).encode()).hexdigest()[:8]}",
        ),
        asset_id=asset_id,
        signer_id=signer_id,
        assertion_type=assertion_type,
        payload=payload,
        created_at=created_at,
        signature=c2pa.get("signature", ""),
    )


def prc_manifest_to_c2pa_claims(manifest: AssetManifest) -> Dict[str, Any]:
    """Convert a PRC AssetManifest to C2PA claim format."""
    claim = {
        "claim_generator": "PRC/0.2.0",
        "title": manifest.asset_id,
        "format": manifest.media_type,
        "instance_id": f"urn:uuid:{manifest.asset_id}",
        "assertions": [],
        "signature": {
            "issuer": manifest.creator_id,
            "date": manifest.created_at.isoformat(),
        },
    }

    if manifest.parent_asset_ids:
        claim["claim_generator_hints"] = {
            "parent_assertions": manifest.parent_asset_ids,
        }

    if manifest.metadata_hash:
        claim["metadata"] = {"hash": manifest.metadata_hash}

    return claim


def prc_manifest_to_c2pa_hash_uri(manifest: AssetManifest) -> str:
    """Convert a PRC AssetManifest content hash to a C2PA Hash URI format."""
    return f"self#jumbf=/c2pa/content-hashes/sha256:{manifest.content_hash}"


def prc_bundle_to_c2pa_manifest(bundle_data: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a PRC provenance bundle to a C2PA manifest format."""
    c2pa_manifest = {
        "vendor": "prc-provenance",
        "claim": {
            "assertions": [],
            "signature": {
                "type": "Ed25519",
            },
        },
        "assertion_store": [],
    }

    for identity in bundle_data.get("identities", []):
        c2pa_manifest["claim"]["signature"]["issuer"] = identity["id"]
        c2pa_manifest["claim"]["signature"]["public_key"] = identity["public_key"]

    for manifest in bundle_data.get("manifests", []):
        claim = prc_manifest_to_c2pa_claims(AssetManifest(**manifest))
        c2pa_manifest["claim"]["assertions"].append(claim)

    for asset_id, assertions in bundle_data.get("assertions", {}).items():
        for a_data in assertions:
            assertion = Assertion(**a_data)
            c2pa_assertion = prc_assertion_to_c2pa(assertion)
            c2pa_manifest["assertion_store"].append(c2pa_assertion)

    return c2pa_manifest


def c2pa_manifest_to_prc_bundle(c2pa: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a C2PA manifest to a PRC provenance bundle format."""
    bundle = {
        "identities": [],
        "manifests": [],
        "assertions": {},
        "log": {"entries": []},
    }

    claim = c2pa.get("claim", {})
    signature = claim.get("signature", {})

    if signature.get("issuer"):
        bundle["identities"].append(
            {
                "id": signature["issuer"],
                "public_key": signature.get("public_key", ""),
                "type": "person",
                "created_at": signature.get("date", datetime.now(timezone.utc).isoformat()),
            }
        )

    for assertion in c2pa.get("assertion_store", []):
        asset_id = assertion.get("instanceId", "unknown")
        prc_assertion = c2pa_to_prc_assertion(
            assertion, asset_id, signature.get("issuer", "unknown")
        )
        if asset_id not in bundle["assertions"]:
            bundle["assertions"][asset_id] = []
        bundle["assertions"][asset_id].append(prc_assertion.model_dump(exclude_none=True))

    return bundle
