"""Platform multi-tenant organization, user, project, API key, and audit models."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Organization:
    """Top-level tenant boundary in EcoTrace Cloud."""

    name: str
    org_id: str = field(default_factory=lambda: f"org_{uuid.uuid4().hex[:16]}")
    slug: str = ""
    created_at: datetime = field(default_factory=_utc_now)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.slug:
            self.slug = self.name.lower().strip().replace(" ", "-")

    @property
    def tenant_id(self) -> str:
        return self.org_id

    def to_dict(self) -> Dict[str, Any]:
        return {
            "org_id": self.org_id,
            "tenant_id": self.org_id,
            "name": self.name,
            "slug": self.slug,
            "created_at": self.created_at.isoformat(),
            "metadata": self.metadata,
        }


@dataclass
class User:
    """User belonging to one or more Organizations."""

    email: str
    org_id: str
    name: str = ""
    role: str = "member"  # owner, admin, member, viewer
    user_id: str = field(default_factory=lambda: f"usr_{uuid.uuid4().hex[:16]}")
    password_hash: Optional[str] = field(default=None, repr=False)
    is_active: bool = True
    email_verified: bool = False
    last_login_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None
    onboarding_step: str = "welcome"
    onboarding_completed: bool = False
    created_at: datetime = field(default_factory=_utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_id": self.user_id,
            "org_id": self.org_id,
            "email": self.email,
            "name": self.name,
            "role": self.role,
            "is_active": self.is_active,
            "email_verified": self.email_verified,
            "last_login_at": self.last_login_at.isoformat() if self.last_login_at else None,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "onboarding_step": self.onboarding_step,
            "onboarding_completed": self.onboarding_completed,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class OrganizationMembership:
    """Membership binding a User to an Organization with a scoped role."""

    organization_id: str
    user_id: str
    role: str = "member"  # owner, admin, member, viewer
    membership_id: str = field(default_factory=lambda: f"mem_{uuid.uuid4().hex[:16]}")
    created_at: datetime = field(default_factory=_utc_now)
    organization_name: Optional[str] = None
    organization_slug: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "membership_id": self.membership_id,
            "organization_id": self.organization_id,
            "org_id": self.organization_id,
            "user_id": self.user_id,
            "role": self.role,
            "created_at": self.created_at.isoformat(),
        }
        if self.organization_name is not None:
            out["organization_name"] = self.organization_name
        if self.organization_slug is not None:
            out["organization_slug"] = self.organization_slug
        return out


@dataclass
class UserSession:
    """Server-side authenticated customer session bound to a User, active Org, and CSRF token."""

    user_id: str
    active_org_id: str
    session_token_hash: str
    csrf_token: str
    expires_at: datetime
    active_project_id: Optional[str] = None
    session_id: str = field(default_factory=lambda: f"usess_{uuid.uuid4().hex[:16]}")
    created_at: datetime = field(default_factory=_utc_now)
    last_seen_at: Optional[datetime] = None
    revoked: bool = False

    @property
    def is_expired(self) -> bool:
        exp = (
            self.expires_at
            if self.expires_at.tzinfo is not None
            else self.expires_at.replace(tzinfo=timezone.utc)
        )
        return datetime.now(timezone.utc) >= exp

    @property
    def is_active(self) -> bool:
        return not self.revoked and not self.is_expired


@dataclass
class Project:
    """Registered EcoTrace project boundary scoped inside an Organization (tenant)."""

    name: str
    project_id: str = field(default_factory=lambda: f"proj_{uuid.uuid4().hex[:16]}")
    tenant_id: str = "org_default"
    slug: str = ""
    owner_id: Optional[str] = None
    environment: str = "production"
    language: str = "python"
    retention_days: Optional[int] = None
    capture_content_allowed: bool = False
    max_logical_requests: Optional[int] = None
    max_reported_tokens: Optional[int] = None
    updated_at: Optional[datetime] = None
    created_at: datetime = field(default_factory=_utc_now)
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.slug:
            self.slug = self.name.lower().strip().replace(" ", "-")

    @property
    def org_id(self) -> str:
        return self.tenant_id

    def to_dict(self) -> Dict[str, Any]:
        return {
            "project_id": self.project_id,
            "tenant_id": self.tenant_id,
            "org_id": self.tenant_id,
            "name": self.name,
            "slug": self.slug,
            "owner_id": self.owner_id,
            "environment": self.environment,
            "language": self.language,
            "retention_days": self.retention_days,
            "capture_content_allowed": self.capture_content_allowed,
            "max_logical_requests": self.max_logical_requests,
            "max_reported_tokens": self.max_reported_tokens,
            "updated_at": self.updated_at.isoformat() if self.updated_at else None,
            "created_at": self.created_at.isoformat(),
            "metadata": self.metadata,
        }


@dataclass
class APIKeyRecord:
    """Hashed API key record scoped strictly to a single Tenant & Project."""

    project_id: str
    name: str
    key_prefix: str
    key_hash: str
    tenant_id: str = "org_default"
    key_id: str = field(default_factory=lambda: f"key_{uuid.uuid4().hex[:16]}")
    scopes: List[str] = field(default_factory=lambda: ["ingest", "dashboard", "read", "write", "admin"])
    revoked: bool = False
    expires_at: Optional[datetime] = None
    rotated_from_key_id: Optional[str] = None
    revoked_at: Optional[datetime] = None
    created_at: datetime = field(default_factory=_utc_now)
    last_used_at: Optional[datetime] = None

    @property
    def is_expired(self) -> bool:
        if self.expires_at is None:
            return False
        exp = (
            self.expires_at
            if self.expires_at.tzinfo is not None
            else self.expires_at.replace(tzinfo=timezone.utc)
        )
        return datetime.now(timezone.utc) >= exp

    @property
    def is_active(self) -> bool:
        return not self.revoked and not self.is_expired

    def has_scope(self, scope: str) -> bool:
        """Check permission while separating ingestion (`ingest`/`write`) from dashboard (`dashboard`/`read`)."""
        if "admin" in self.scopes:
            return True
        if scope in ("ingest", "write"):
            return ("ingest" in self.scopes) or ("write" in self.scopes)
        if scope in ("dashboard", "read"):
            return ("dashboard" in self.scopes) or ("read" in self.scopes)
        return scope in self.scopes

    def to_public_dict(self) -> Dict[str, Any]:
        """Return safe representation without exposing key_hash or secret value."""
        return {
            "key_id": self.key_id,
            "tenant_id": self.tenant_id,
            "project_id": self.project_id,
            "name": self.name,
            "key_prefix": self.key_prefix,
            "scopes": list(self.scopes),
            "revoked": self.revoked,
            "expired": self.is_expired,
            "active": self.is_active,
            "expires_at": self.expires_at.isoformat() if self.expires_at else None,
            "rotated_from_key_id": self.rotated_from_key_id,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "created_at": self.created_at.isoformat(),
            "last_used_at": self.last_used_at.isoformat() if self.last_used_at else None,
        }


@dataclass
class AuditLogEntry:
    """Immutable audit log entry for sensitive tenant/project operations."""

    tenant_id: str
    action: str
    resource_type: str
    resource_id: Optional[str] = None
    project_id: Optional[str] = None
    actor_key_id: Optional[str] = None
    request_id: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)
    audit_id: str = field(default_factory=lambda: f"aud_{uuid.uuid4().hex[:16]}")
    created_at: datetime = field(default_factory=_utc_now)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "audit_id": self.audit_id,
            "tenant_id": self.tenant_id,
            "project_id": self.project_id,
            "actor_key_id": self.actor_key_id,
            "action": self.action,
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "request_id": self.request_id,
            "details": self.details,
            "created_at": self.created_at.isoformat(),
        }


@dataclass
class DashboardSession:
    """Server-side authenticated dashboard session bound to an active API key & CSRF token."""

    key_id: str
    tenant_id: str
    project_id: str
    session_token_hash: str
    csrf_token: str
    expires_at: datetime
    session_id: str = field(default_factory=lambda: f"sess_{uuid.uuid4().hex[:16]}")
    created_at: datetime = field(default_factory=_utc_now)
    revoked: bool = False

    @property
    def is_expired(self) -> bool:
        exp = (
            self.expires_at
            if self.expires_at.tzinfo is not None
            else self.expires_at.replace(tzinfo=timezone.utc)
        )
        return datetime.now(timezone.utc) >= exp

    @property
    def is_active(self) -> bool:
        return not self.revoked and not self.is_expired
