"""Multi-tenant Organization, User, Project, API Key, and Audit Log store (SQLite & PostgreSQL)."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import uuid
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ecotrace.exceptions import StorageError
from ecotrace.platform.models import (
    APIKeyRecord,
    AuditLogEntry,
    DashboardSession,
    Organization,
    Project,
    User,
)
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.utils.sanitization import redact_secrets, sanitize_error_message

ACCEPTED_KEY_PREFIXES = ("et_live_", "eco_")
ALLOWED_SCOPES = frozenset({"ingest", "write", "dashboard", "read", "admin"})
_UNSET = object()


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def _parse_dt(raw: Any) -> Optional[datetime]:
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo is not None else raw.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(str(raw))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


class PlatformStore:
    """Thread-safe persistence for Organizations, Users, Projects, Hashed API Keys, and Audit Logs."""

    def __init__(
        self,
        db_path: str = "ecotrace.db",
        *,
        db: Optional[DatabaseAdapter] = None,
    ) -> None:
        self._db_path = db_path
        self._owns_db = db is None
        self._db = db or DatabaseAdapter(backend="sqlite", db_path=db_path)

    @property
    def db(self) -> DatabaseAdapter:
        return self._db

    @contextmanager
    def transaction(
        self, *, statement_timeout_ms: Optional[int] = None
    ) -> Iterator[Any]:
        """Run multi-step platform mutations in a single atomic DB transaction."""
        with self._db.transaction(statement_timeout_ms=statement_timeout_ms) as conn:
            yield conn

    def _exec(self, sql: str, params: Sequence[Any] = (), *, conn: Any = None) -> int:
        if conn is not None:
            return self._db.execute(sql, params, conn=conn)
        return self._db.execute(sql, params)

    def _fetchone(self, sql: str, params: Sequence[Any] = (), *, conn: Any = None) -> Any:
        if conn is not None:
            return self._db.fetchone(sql, params, conn=conn)
        return self._db.fetchone(sql, params)

    def _tx(self, conn: Any) -> Any:
        return nullcontext(conn) if conn is not None else self._db.transaction()

    # --- Organizations (Tenants) ---

    def create_organization(
        self,
        name: str,
        *,
        org_id: Optional[str] = None,
        slug: Optional[str] = None,
        metadata: Optional[Dict[str, Any]] = None,
        conn: Any = None,
    ) -> Organization:
        clean_name = name.strip()
        if not clean_name:
            raise StorageError("Organization name must be non-empty")
        base_slug = (slug or clean_name.lower().replace(" ", "-")).strip()
        unique_slug = f"{base_slug}-{uuid.uuid4().hex[:6]}" if slug is None else base_slug
        org = Organization(
            name=clean_name,
            org_id=org_id or f"org_{uuid.uuid4().hex[:16]}",
            slug=unique_slug,
            metadata=redact_secrets(metadata or {}),
        )
        try:
            self._exec(
                """
                INSERT INTO organizations (org_id, name, slug, created_at, metadata)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    org.org_id,
                    org.name,
                    org.slug,
                    org.created_at.isoformat(),
                    json.dumps(org.metadata, default=str),
                ),
                conn=conn,
            )
            return org
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(
                f"Failed to create organization: {sanitize_error_message(exc)}"
            ) from exc

    def _row_to_org(self, row: Any) -> Organization:
        meta = json.loads(row["metadata"]) if row["metadata"] else {}
        return Organization(
            org_id=row["org_id"],
            name=row["name"],
            slug=row["slug"],
            created_at=_parse_dt(row["created_at"]) or datetime.now(timezone.utc),
            metadata=meta if isinstance(meta, dict) else {},
        )

    def get_organization(
        self, org_id: str, *, conn: Any = None
    ) -> Optional[Organization]:
        row = self._fetchone(
            "SELECT * FROM organizations WHERE org_id = ?", (org_id,), conn=conn
        )
        return self._row_to_org(row) if row is not None else None

    def ensure_organization(
        self, org_id: str, name: Optional[str] = None, *, conn: Any = None
    ) -> Organization:
        existing = self.get_organization(org_id, conn=conn)
        if existing is not None:
            return existing
        return self.create_organization(
            name=name or f"Tenant {org_id}",
            org_id=org_id,
            slug=f"org-{org_id[-8:].lower()}-{uuid.uuid4().hex[:4]}",
            conn=conn,
        )

    def list_organizations(self) -> List[Organization]:
        rows = self._db.fetchall("SELECT * FROM organizations ORDER BY created_at DESC")
        return [self._row_to_org(r) for r in rows]

    # --- Users ---

    def create_user(
        self,
        org_id: str,
        email: str,
        *,
        name: str = "",
        role: str = "member",
        conn: Any = None,
    ) -> User:
        user = User(
            email=email.strip().lower(),
            org_id=org_id,
            name=name.strip(),
            role=role,
        )
        try:
            with self._tx(conn) as tx_conn:
                if self.get_organization(org_id, conn=tx_conn) is None:
                    raise StorageError(f"Unknown organization: {org_id}")
                self._exec(
                    """
                    INSERT INTO users (user_id, org_id, email, name, role, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user.user_id,
                        user.org_id,
                        user.email,
                        user.name,
                        user.role,
                        user.created_at.isoformat(),
                    ),
                    conn=tx_conn,
                )
            return user
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(
                f"Failed to create user: {sanitize_error_message(exc)}"
            ) from exc

    def list_users(self, org_id: str) -> List[User]:
        rows = self._db.fetchall(
            "SELECT * FROM users WHERE org_id = ? ORDER BY created_at DESC",
            (org_id,),
        )
        return [
            User(
                user_id=r["user_id"],
                org_id=r["org_id"],
                email=r["email"],
                name=r["name"],
                role=r["role"],
                created_at=_parse_dt(r["created_at"]) or datetime.now(timezone.utc),
            )
            for r in rows
        ]

    # --- Projects ---

    def create_project(
        self,
        name: str,
        *,
        project_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        slug: Optional[str] = None,
        owner_id: Optional[str] = None,
        environment: str = "production",
        retention_days: Optional[int] = None,
        capture_content_allowed: bool = False,
        max_logical_requests: Optional[int] = None,
        max_reported_tokens: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
        conn: Any = None,
    ) -> Project:
        """Create and persist a new tenant-scoped project."""
        for label, qval in (
            ("max_logical_requests", max_logical_requests),
            ("max_reported_tokens", max_reported_tokens),
        ):
            if qval is not None:
                if isinstance(qval, bool) or not isinstance(qval, int) or qval <= 0:
                    raise StorageError(f"{label} must be a positive integer or None")

        try:
            with self._tx(conn) as tx_conn:
                effective_tenant = tenant_id
                if effective_tenant is None:
                    # Create a dedicated isolated organization per top-level registration so tenants never share org_id
                    org = self.create_organization(
                        name=f"{name.strip()} Org", conn=tx_conn
                    )
                    effective_tenant = org.org_id
                else:
                    self.ensure_organization(effective_tenant, conn=tx_conn)

                kwargs: Dict[str, Any] = {
                    "name": name,
                    "tenant_id": effective_tenant,
                    "slug": slug or "",
                    "owner_id": owner_id,
                    "environment": environment,
                    "retention_days": retention_days,
                    "capture_content_allowed": capture_content_allowed,
                    "max_logical_requests": max_logical_requests,
                    "max_reported_tokens": max_reported_tokens,
                    "metadata": redact_secrets(metadata or {}),
                }
                if project_id is not None:
                    kwargs["project_id"] = project_id
                proj = Project(**kwargs)

                self._exec(
                    """
                    INSERT INTO projects
                        (project_id, tenant_id, name, slug, owner_id, environment,
                         retention_days, capture_content_allowed,
                         max_logical_requests, max_reported_tokens, created_at, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proj.project_id,
                        proj.tenant_id,
                        proj.name,
                        proj.slug,
                        proj.owner_id,
                        proj.environment,
                        proj.retention_days,
                        1 if proj.capture_content_allowed else 0,
                        proj.max_logical_requests,
                        proj.max_reported_tokens,
                        proj.created_at.isoformat(),
                        json.dumps(proj.metadata, default=str),
                    ),
                    conn=tx_conn,
                )
                return proj
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(
                f"Failed to create project: {sanitize_error_message(exc)}"
            ) from exc

    def _row_to_project(self, row: Any) -> Project:
        meta = json.loads(row["metadata"]) if row["metadata"] else {}
        row_keys = set(row.keys()) if hasattr(row, "keys") else set()
        max_req = row["max_logical_requests"] if "max_logical_requests" in row_keys else None
        max_tok = row["max_reported_tokens"] if "max_reported_tokens" in row_keys else None
        return Project(
            project_id=row["project_id"],
            tenant_id=row["tenant_id"] or "org_default",
            name=row["name"],
            slug=row["slug"],
            owner_id=row["owner_id"],
            environment=row["environment"] or "production",
            retention_days=row["retention_days"],
            capture_content_allowed=bool(row["capture_content_allowed"]),
            max_logical_requests=int(max_req) if max_req is not None else None,
            max_reported_tokens=int(max_tok) if max_tok is not None else None,
            created_at=_parse_dt(row["created_at"]) or datetime.now(timezone.utc),
            metadata=meta if isinstance(meta, dict) else {},
        )

    def get_project(
        self, project_id: str, *, tenant_id: Optional[str] = None, conn: Any = None
    ) -> Optional[Project]:
        if tenant_id is not None:
            row = self._fetchone(
                "SELECT * FROM projects WHERE project_id = ? AND tenant_id = ?",
                (project_id, tenant_id),
                conn=conn,
            )
        else:
            row = self._fetchone(
                "SELECT * FROM projects WHERE project_id = ?",
                (project_id,),
                conn=conn,
            )
        return self._row_to_project(row) if row is not None else None

    def list_projects(
        self,
        owner_id: Optional[str] = None,
        *,
        tenant_id: Optional[str] = None,
    ) -> List[Project]:
        clauses: List[str] = []
        params: List[Any] = []
        if tenant_id is not None:
            clauses.append("tenant_id = ?")
            params.append(tenant_id)
        if owner_id is not None:
            clauses.append("owner_id = ?")
            params.append(owner_id)
        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self._db.fetchall(
            f"SELECT * FROM projects {where} ORDER BY created_at DESC",
            params,
        )
        return [self._row_to_project(r) for r in rows]

    def update_project_policy(
        self,
        project_id: str,
        *,
        tenant_id: str,
        retention_days: Any = _UNSET,
        capture_content_allowed: Optional[bool] = None,
        environment: Optional[str] = None,
        max_logical_requests: Any = _UNSET,
        max_reported_tokens: Any = _UNSET,
        conn: Any = None,
    ) -> Optional[Project]:
        """Update retention, content capture, environment, or quota policy within strict tenant scope."""
        assignments: List[str] = []
        params: List[Any] = []

        if retention_days is not _UNSET:
            if retention_days is not None:
                if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 0:
                    raise StorageError("retention_days must be a non-negative integer or None")
            assignments.append("retention_days = ?")
            params.append(retention_days)

        if capture_content_allowed is not None:
            assignments.append("capture_content_allowed = ?")
            params.append(1 if capture_content_allowed else 0)

        if environment is not None:
            clean_env = environment.strip()
            if not clean_env:
                raise StorageError("environment must be a non-empty string")
            assignments.append("environment = ?")
            params.append(clean_env[:64])

        for col, qval in (
            ("max_logical_requests", max_logical_requests),
            ("max_reported_tokens", max_reported_tokens),
        ):
            if qval is not _UNSET:
                if qval is not None:
                    if isinstance(qval, bool) or not isinstance(qval, int) or qval <= 0:
                        raise StorageError(f"{col} must be a positive integer or None")
                assignments.append(f"{col} = ?")
                params.append(qval)

        if not assignments:
            return self.get_project(project_id, tenant_id=tenant_id, conn=conn)

        params.extend([project_id, tenant_id])
        with self._tx(conn) as tx_conn:
            affected = self._exec(
                f"UPDATE projects SET {', '.join(assignments)} WHERE project_id = ? AND tenant_id = ?",
                params,
                conn=tx_conn,
            )
            if affected == 0:
                return None
            return self.get_project(project_id, tenant_id=tenant_id, conn=tx_conn)

    # --- API Keys ---

    def issue_api_key(
        self,
        project_id: str,
        name: str = "default",
        scopes: Sequence[str] = ("ingest", "dashboard", "read", "write", "admin"),
        *,
        key_prefix: str = "et_live_",
        expires_in_days: Optional[int] = None,
        expires_at: Optional[datetime] = None,
        rotated_from_key_id: Optional[str] = None,
        conn: Any = None,
    ) -> Tuple[str, APIKeyRecord]:
        """Generate a cryptographically secure API key for a project; returns `(raw_secret, record)`."""
        if key_prefix not in ACCEPTED_KEY_PREFIXES:
            raise StorageError(
                f"Unsupported key prefix {key_prefix!r}; expected one of {ACCEPTED_KEY_PREFIXES}"
            )

        raw_key = f"{key_prefix}{secrets.token_urlsafe(32)}"
        prefix_display = raw_key[:14]
        key_hash = hash_api_key(raw_key)

        effective_exp = expires_at
        if effective_exp is None and expires_in_days is not None:
            effective_exp = datetime.now(timezone.utc) + timedelta(days=expires_in_days)

        try:
            with self._tx(conn) as tx_conn:
                proj = self.get_project(project_id, conn=tx_conn)
                if proj is None:
                    raise StorageError(f"Unknown project: {project_id}")

                record = APIKeyRecord(
                    tenant_id=proj.tenant_id,
                    project_id=project_id,
                    name=name,
                    key_prefix=prefix_display,
                    key_hash=key_hash,
                    scopes=list(scopes),
                    expires_at=effective_exp,
                    rotated_from_key_id=rotated_from_key_id,
                )

                self._exec(
                    """
                    INSERT INTO api_keys
                        (key_id, tenant_id, project_id, name, key_prefix, key_hash,
                         scopes, revoked, expires_at, rotated_from_key_id, revoked_at,
                         created_at, last_used_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.key_id,
                        record.tenant_id,
                        record.project_id,
                        record.name,
                        record.key_prefix,
                        record.key_hash,
                        json.dumps(record.scopes),
                        0,
                        record.expires_at.isoformat() if record.expires_at else None,
                        record.rotated_from_key_id,
                        None,
                        record.created_at.isoformat(),
                        None,
                    ),
                    conn=tx_conn,
                )
                return raw_key, record
        except StorageError:
            raise
        except Exception as exc:
            raise StorageError(
                f"Failed to issue API key: {sanitize_error_message(exc)}"
            ) from exc

    def _row_to_key(self, row: Any) -> APIKeyRecord:
        scopes = json.loads(row["scopes"]) if row["scopes"] else []
        return APIKeyRecord(
            key_id=row["key_id"],
            tenant_id=row["tenant_id"] or "org_default",
            project_id=row["project_id"],
            name=row["name"],
            key_prefix=row["key_prefix"],
            key_hash=row["key_hash"],
            scopes=scopes if isinstance(scopes, list) else [],
            revoked=bool(row["revoked"]),
            expires_at=_parse_dt(row["expires_at"]),
            rotated_from_key_id=row["rotated_from_key_id"],
            revoked_at=_parse_dt(row["revoked_at"]),
            created_at=_parse_dt(row["created_at"]) or datetime.now(timezone.utc),
            last_used_at=_parse_dt(row["last_used_at"]),
        )

    def verify_api_key(self, raw_key: str) -> Optional[APIKeyRecord]:
        """Verify an incoming API key using constant-time digest comparison and expiry checks."""
        if not raw_key or not raw_key.startswith(ACCEPTED_KEY_PREFIXES):
            return None
        candidate_hash = hash_api_key(raw_key)
        row = self._db.fetchone(
            "SELECT * FROM api_keys WHERE key_hash = ?", (candidate_hash,)
        )
        if row is None:
            return None
        record = self._row_to_key(row)
        if record.revoked or record.is_expired:
            return None
        if not hmac.compare_digest(record.key_hash, candidate_hash):
            return None
        now = datetime.now(timezone.utc)
        last_used = record.last_used_at
        if last_used is None or (now - last_used).total_seconds() >= 300.0:
            now_iso = now.isoformat()
            self._db.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE key_id = ?",
                (now_iso, record.key_id),
            )
            record.last_used_at = now
        return record

    def list_api_keys(
        self, project_id: str, *, tenant_id: Optional[str] = None
    ) -> List[APIKeyRecord]:
        if tenant_id is not None:
            rows = self._db.fetchall(
                "SELECT * FROM api_keys WHERE project_id = ? AND tenant_id = ? ORDER BY created_at DESC",
                (project_id, tenant_id),
            )
        else:
            rows = self._db.fetchall(
                "SELECT * FROM api_keys WHERE project_id = ? ORDER BY created_at DESC",
                (project_id,),
            )
        return [self._row_to_key(r) for r in rows]

    def get_api_key(
        self,
        key_id: str,
        *,
        project_id: str,
        tenant_id: Optional[str] = None,
        conn: Any = None,
    ) -> Optional[APIKeyRecord]:
        if tenant_id is not None:
            row = self._fetchone(
                "SELECT * FROM api_keys WHERE key_id = ? AND project_id = ? AND tenant_id = ?",
                (key_id, project_id, tenant_id),
                conn=conn,
            )
        else:
            row = self._fetchone(
                "SELECT * FROM api_keys WHERE key_id = ? AND project_id = ?",
                (key_id, project_id),
                conn=conn,
            )
        return self._row_to_key(row) if row is not None else None

    def revoke_api_key(
        self,
        key_id: str,
        project_id: str,
        *,
        tenant_id: Optional[str] = None,
        conn: Any = None,
    ) -> bool:
        """Revoke an API key only if it belongs to `project_id` (and `tenant_id` if given)."""
        now_iso = datetime.now(timezone.utc).isoformat()
        with self._tx(conn) as tx_conn:
            if tenant_id is not None:
                affected = self._exec(
                    "UPDATE api_keys SET revoked = 1, revoked_at = ? WHERE key_id = ? AND project_id = ? AND tenant_id = ?",
                    (now_iso, key_id, project_id, tenant_id),
                    conn=tx_conn,
                )
            else:
                affected = self._exec(
                    "UPDATE api_keys SET revoked = 1, revoked_at = ? WHERE key_id = ? AND project_id = ?",
                    (now_iso, key_id, project_id),
                    conn=tx_conn,
                )
            if affected > 0:
                self.revoke_sessions_for_key(key_id, conn=tx_conn)
            return affected > 0

    def rotate_api_key(
        self,
        key_id: str,
        *,
        project_id: str,
        tenant_id: str,
        revoke_old: bool = True,
        expires_in_days: Optional[int] = None,
        key_prefix: str = "et_live_",
        conn: Any = None,
    ) -> Optional[Tuple[str, APIKeyRecord]]:
        """Issue a replacement key preserving scopes/name and optionally revoking the old key."""
        if expires_in_days is not None:
            if (
                isinstance(expires_in_days, bool)
                or not isinstance(expires_in_days, int)
                or expires_in_days <= 0
            ):
                raise StorageError("expires_in_days must be a positive integer")
        if key_prefix not in ACCEPTED_KEY_PREFIXES:
            raise StorageError(
                f"Unsupported key prefix {key_prefix!r}; expected one of {ACCEPTED_KEY_PREFIXES}"
            )
        with self._tx(conn) as tx_conn:
            old = self.get_api_key(
                key_id, project_id=project_id, tenant_id=tenant_id, conn=tx_conn
            )
            if old is None or old.revoked:
                return None
            raw_new, rec_new = self.issue_api_key(
                project_id=project_id,
                name=f"{old.name} (rotated)",
                scopes=old.scopes,
                key_prefix=key_prefix,
                expires_in_days=expires_in_days,
                rotated_from_key_id=old.key_id,
                conn=tx_conn,
            )
            if revoke_old:
                self.revoke_api_key(
                    old.key_id, project_id=project_id, tenant_id=tenant_id, conn=tx_conn
                )
            return raw_new, rec_new

    # --- Server-Side Dashboard Sessions (HttpOnly + CSRF) ---

    def create_dashboard_session(
        self,
        key_record: APIKeyRecord,
        *,
        ttl_hours: int = 12,
        conn: Any = None,
    ) -> Tuple[str, DashboardSession]:
        """Create a hashed server-side session token + CSRF secret bound to an active key."""
        raw_session_token = f"adomo_sess_{secrets.token_urlsafe(32)}"
        token_hash = hash_api_key(raw_session_token)
        csrf_token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=max(1, ttl_hours))
        if key_record.expires_at is not None:
            key_exp = (
                key_record.expires_at
                if key_record.expires_at.tzinfo is not None
                else key_record.expires_at.replace(tzinfo=timezone.utc)
            )
            if key_exp < expires_at:
                expires_at = key_exp
        sess = DashboardSession(
            key_id=key_record.key_id,
            tenant_id=key_record.tenant_id,
            project_id=key_record.project_id,
            session_token_hash=token_hash,
            csrf_token=csrf_token,
            created_at=now,
            expires_at=expires_at,
        )
        with self._tx(conn) as tx_conn:
            # Opportunistically prune expired/revoked sessions for this key so rows stay bounded
            self._exec(
                "DELETE FROM dashboard_sessions WHERE key_id = ? AND (revoked = 1 OR expires_at < ?)",
                (key_record.key_id, now.isoformat()),
                conn=tx_conn,
            )
            self._exec(
                """
                INSERT INTO dashboard_sessions (
                    session_id, session_token_hash, key_id, tenant_id, project_id,
                    csrf_token, created_at, expires_at, revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    sess.session_id,
                    sess.session_token_hash,
                    sess.key_id,
                    sess.tenant_id,
                    sess.project_id,
                    sess.csrf_token,
                    sess.created_at.isoformat(),
                    sess.expires_at.isoformat(),
                ),
                conn=tx_conn,
            )
        return raw_session_token, sess

    def verify_dashboard_session(
        self, raw_session_token: str
    ) -> Optional[Tuple[DashboardSession, APIKeyRecord]]:
        """Verify an HttpOnly session token and ensure its backing API key remains active."""
        if not raw_session_token or not raw_session_token.startswith("adomo_sess_"):
            return None
        row = self._db.fetchone(
            "SELECT * FROM dashboard_sessions WHERE session_token_hash = ?",
            (hash_api_key(raw_session_token),),
        )
        if row is None:
            return None
        sess = DashboardSession(
            session_id=row["session_id"],
            session_token_hash=row["session_token_hash"],
            key_id=row["key_id"],
            tenant_id=row["tenant_id"],
            project_id=row["project_id"],
            csrf_token=row["csrf_token"],
            created_at=_parse_dt(row["created_at"]) or datetime.now(timezone.utc),
            expires_at=_parse_dt(row["expires_at"]) or datetime.now(timezone.utc),
            revoked=bool(row["revoked"]),
        )
        if not sess.is_active:
            return None
        key_rec = self.get_api_key(sess.key_id, project_id=sess.project_id, tenant_id=sess.tenant_id)
        if key_rec is None or not key_rec.is_active:
            self.revoke_dashboard_session(raw_session_token)
            return None
        return sess, key_rec

    def revoke_dashboard_session(self, raw_session_token: str) -> bool:
        if not raw_session_token:
            return False
        affected = self._db.execute(
            "UPDATE dashboard_sessions SET revoked = 1 WHERE session_token_hash = ?",
            (hash_api_key(raw_session_token),),
        )
        return affected > 0

    def revoke_sessions_for_key(self, key_id: str, *, conn: Any = None) -> int:
        return self._exec(
            "UPDATE dashboard_sessions SET revoked = 1 WHERE key_id = ?",
            (key_id,),
            conn=conn,
        )

    # --- Audit Logs ---

    def record_audit_log(
        self,
        *,
        tenant_id: str,
        action: str,
        resource_type: str,
        resource_id: Optional[str] = None,
        project_id: Optional[str] = None,
        actor_key_id: Optional[str] = None,
        request_id: Optional[str] = None,
        details: Optional[Dict[str, Any]] = None,
        conn: Any = None,
    ) -> AuditLogEntry:
        entry = AuditLogEntry(
            tenant_id=tenant_id,
            project_id=project_id,
            actor_key_id=actor_key_id,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            request_id=request_id,
            details=redact_secrets(details or {}),
        )
        self._exec(
            """
            INSERT INTO audit_logs
                (audit_id, tenant_id, project_id, actor_key_id, action,
                 resource_type, resource_id, request_id, details_json, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                entry.audit_id,
                entry.tenant_id,
                entry.project_id,
                entry.actor_key_id,
                entry.action,
                entry.resource_type,
                entry.resource_id,
                entry.request_id,
                json.dumps(entry.details, default=str),
                entry.created_at.isoformat(),
            ),
            conn=conn,
        )
        return entry

    def count_audit_logs(
        self,
        tenant_id: str,
        *,
        project_id: Optional[str] = None,
    ) -> int:
        if project_id is not None:
            row = self._db.fetchone(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE tenant_id = ? AND project_id = ?",
                (tenant_id, project_id),
            )
        else:
            row = self._db.fetchone(
                "SELECT COUNT(*) AS cnt FROM audit_logs WHERE tenant_id = ?",
                (tenant_id,),
            )
        return int(row["cnt"]) if row else 0

    def list_audit_logs(
        self,
        tenant_id: str,
        *,
        project_id: Optional[str] = None,
        limit: int = 50,
        offset: int = 0,
    ) -> List[AuditLogEntry]:
        if project_id is not None:
            rows = self._db.fetchall(
                "SELECT * FROM audit_logs WHERE tenant_id = ? AND project_id = ? "
                "ORDER BY created_at DESC, audit_id DESC LIMIT ? OFFSET ?",
                (tenant_id, project_id, limit, offset),
            )
        else:
            rows = self._db.fetchall(
                "SELECT * FROM audit_logs WHERE tenant_id = ? "
                "ORDER BY created_at DESC, audit_id DESC LIMIT ? OFFSET ?",
                (tenant_id, limit, offset),
            )
        out: List[AuditLogEntry] = []
        for r in rows:
            details = json.loads(r["details_json"]) if r["details_json"] else {}
            out.append(
                AuditLogEntry(
                    audit_id=r["audit_id"],
                    tenant_id=r["tenant_id"],
                    project_id=r["project_id"],
                    actor_key_id=r["actor_key_id"],
                    action=r["action"],
                    resource_type=r["resource_type"],
                    resource_id=r["resource_id"],
                    request_id=r["request_id"],
                    details=details if isinstance(details, dict) else {},
                    created_at=_parse_dt(r["created_at"]) or datetime.now(timezone.utc),
                )
            )
        return out

    def close(self) -> None:
        if self._owns_db:
            self._db.close()
