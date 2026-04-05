import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Optional

from .models import IdentityDocument, AssetManifest, Assertion, TransparencyRecord
from .protocol import ProvenanceBundle
from .log import TransparencyLog


def _parse_datetime(v: Any) -> Any:
    if isinstance(v, str) and v.endswith("Z"):
        try:
            return datetime.fromisoformat(v.replace("Z", "+00:00"))
        except ValueError:
            return v
    return v


def _parse_object(data: Dict[str, Any]) -> Dict[str, Any]:
    return {
        k: _parse_datetime(v) if k in ("created_at", "expires_at", "timestamp") else v
        for k, v in data.items()
    }


def bundle_to_dict(bundle: ProvenanceBundle) -> Dict[str, Any]:
    return {
        "identities": [
            id.model_dump(exclude_none=True) for id in bundle.identities.values()
        ],
        "manifests": [
            m.model_dump(exclude_none=True) for m in bundle.manifests.values()
        ],
        "assertions": {
            asset_id: [a.model_dump(exclude_none=True) for a in asserts]
            for asset_id, asserts in bundle.assertions.items()
        },
        "log": bundle.log.to_dict(),
    }


def bundle_from_dict(data: Dict[str, Any]) -> ProvenanceBundle:
    bundle = ProvenanceBundle()
    for id_data in data.get("identities", []):
        parsed = _parse_object(id_data)
        bundle.add_identity(IdentityDocument(**parsed))
    for m_data in data.get("manifests", []):
        parsed = _parse_object(m_data)
        bundle.add_manifest(AssetManifest(**parsed))
    for asset_id, assertions in data.get("assertions", {}).items():
        for a_data in assertions:
            parsed = _parse_object(a_data)
            bundle.add_assertion(Assertion(**parsed))
    if "log" in data:
        bundle.log = TransparencyLog.from_dict(data["log"])
    return bundle


def bundle_to_json(bundle: ProvenanceBundle, indent: Optional[int] = None) -> str:
    return json.dumps(bundle_to_dict(bundle), indent=indent, default=str)


def bundle_from_json(s: str) -> ProvenanceBundle:
    return bundle_from_dict(json.loads(s))


def save_bundle(bundle: ProvenanceBundle, path: Path):
    with open(path, "w") as f:
        f.write(bundle_to_json(bundle, indent=2))


def load_bundle(path: Path) -> ProvenanceBundle:
    if not path.exists():
        return ProvenanceBundle()
    with open(path, "r") as f:
        return bundle_from_json(f.read())
