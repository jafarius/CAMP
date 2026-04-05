"""PRC core object schemas."""

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, field_validator


class IdentityType(str, Enum):
    """Type of identity that can sign claims."""

    PERSON = "person"
    ORG = "org"
    DEVICE = "device"
    SOFTWARE = "software"


def _canonicalize_value(v: Any) -> Any:
    if isinstance(v, datetime):
        return v.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    if isinstance(v, dict):
        return _canonicalize_dict(v)
    if isinstance(v, list):
        return [_canonicalize_value(i) for i in v]
    if isinstance(v, Enum):
        return v.value
    return v


def _canonicalize_dict(d: Dict[str, Any]) -> Dict[str, Any]:
    return {k: _canonicalize_value(v) for k, v in sorted(d.items()) if v is not None}


class PRCBaseModel(BaseModel):
    """Base class for all PRC objects with canonical serialization."""

    def canonical_dict(self) -> Dict[str, Any]:
        return _canonicalize_dict(self.model_dump(exclude_none=True))


class IdentityDocument(PRCBaseModel):
    """Represents an actor (person, org, device, software) that can sign claims."""

    id: str
    public_key: str
    type: IdentityType
    issuer: Optional[str] = None
    created_at: datetime
    expires_at: Optional[datetime] = None
    signature: Optional[str] = None

    def signable_dict(self) -> Dict[str, Any]:
        d = self.canonical_dict()
        d.pop("signature", None)
        return d

    def is_expired(self, at: Optional[datetime] = None) -> bool:
        if self.expires_at is None:
            return False
        check = at or datetime.now(timezone.utc)
        return check >= self.expires_at


class AssetManifest(PRCBaseModel):
    """Canonical record for a piece of content, identified by its hash."""

    asset_id: str
    content_hash: str
    media_type: str
    created_at: datetime
    creator_id: str
    parent_asset_ids: Optional[List[str]] = None
    metadata_hash: Optional[str] = None


class AssertionType(str, Enum):
    """Standard assertion types for provenance claims."""

    CREATED = "created"
    CAPTURED_BY_DEVICE = "captured_by_device"
    GENERATED_BY_MODEL = "generated_by_model"
    EDITED = "edited"
    TRANSCODED = "transcoded"
    PUBLISHED = "published"
    REVIEWED = "reviewed"


class Assertion(PRCBaseModel):
    """A signed statement about an asset."""

    assertion_id: str
    asset_id: str
    signer_id: str
    assertion_type: str
    payload: Dict[str, Any]
    created_at: datetime
    signature: str

    @field_validator("assertion_type")
    @classmethod
    def validate_assertion_type(cls, v: str) -> str:
        known = {t.value for t in AssertionType}
        if v not in known:
            raise ValueError(
                f"Unknown assertion_type '{v}'. Known types: {', '.join(sorted(known))}"
            )
        return v

    def signable_dict(self) -> Dict[str, Any]:
        d = self.canonical_dict()
        d.pop("signature", None)
        return d


class TransparencyRecord(PRCBaseModel):
    """Append-only public log entry."""

    log_index: int
    object_hash: str
    object_type: str
    timestamp: datetime
    inclusion_proof: Optional[Dict[str, Any]] = None
