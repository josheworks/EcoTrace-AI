"""Platform project & API key models (Milestone M6)."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


@dataclass
class Project:
    """Registered EcoTrace project boundary for multi-tenant isolation."""

    name: str
    project_id: str = field(default_factory=lambda: f"proj_{uuid.uuid4().hex[:16]}")
    slug: str = ""
    owner_id: Optional[str] = None
    retention_days: Optional[int] = None
    capture_content_allowed: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.slug:
            self.slug = self.name.lower().strip().replace(" ", "-")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "project_id": self.project_id,
            "name": self.name,
            "slug": self.slug,
            "owner_id": self.owner_id,
            "retention_days": self.retention_days,
            "capture_content_allowed": self.capture_content_allowed,
            "created_at": self.created_at.isoformat(),
            "metadata": self.metadata,
        }


@dataclass
class APIKeyRecord:
    """Hashed API key record scoped strictly to a single Project."""

    project_id: str
    name: str
    key_prefix: str
    key_hash: str
    key_id: str = field(default_factory=lambda: f"key_{uuid.uuid4().hex[:16]}")
    scopes: List[str] = field(default_factory=lambda: ["read", "write", "admin"])
    revoked: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    last_used_at: Optional[datetime] = None

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes or "admin" in self.scopes

    def to_public_dict(self) -> Dict[str, Any]:
        """Return safe representation without exposing key_hash or secret value."""
        return {
            "key_id": self.key_id,
            "project_id": self.project_id,
            "name": self.name,
            "key_prefix": self.key_prefix,
            "scopes": list(self.scopes),
            "revoked": self.revoked,
            "created_at": self.created_at.isoformat(),
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
        }
