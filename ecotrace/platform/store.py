"""Multi-tenant Organization, User, Project, API Key, and Audit Log store (SQLite & PostgreSQL)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import uuid
from contextlib import contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

from ecotrace.exceptions import StorageError, TenantConflictError, ValidationError
from ecotrace.platform.models import (
    APIKeyRecord,
    AuditLogEntry,
    DashboardSession,
    Organization,
    OrganizationMembership,
    Project,
    User,
    UserSession,
)
from ecotrace.storage.database import DatabaseAdapter
from ecotrace.utils.sanitization import redact_secrets, sanitize_error_message

ACCEPTED_KEY_PREFIXES = ("et_live_", "eco_")
ALLOWED_SCOPES = frozenset({"ingest", "write", "dashboard", "read", "admin"})
USER_ROLES = frozenset({"owner", "admin", "member", "viewer"})
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1
_SCRYPT_DKLEN = 32
_SCRYPT_MAXMEM = 64 * 1024 * 1024
_DUMMY_SCRYPT_SALT = b"adomo_dummy_salt"
_DUMMY_SCRYPT_DIGEST = hashlib.scrypt(
    b"dummy-timing-guard",
    salt=_DUMMY_SCRYPT_SALT,
    n=_SCRYPT_N,
    r=_SCRYPT_R,
    p=_SCRYPT_P,
    maxmem=_SCRYPT_MAXMEM,
    dklen=_SCRYPT_DKLEN,
)
_UNSET = object()


def hash_api_key(raw_key: str) -> str:
    """Return SHA-256 hex digest of an API key."""
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


def normalize_email(email: str) -> str:
    """Normalize and validate an email address."""
    if not isinstance(email, str):
        raise ValidationError("Valid email address is required")
    cleaned = email.strip().lower()
    if not cleaned or len(cleaned) > 254 or not _EMAIL_RE.match(cleaned):
        raise ValidationError("Valid email address is required")
    return cleaned


def validate_password_policy(password: str) -> str:
    """Enforce customer password complexity policy."""
    if not isinstance(password, str) or "\x00" in password:
        raise ValidationError("Password must be a valid string")
    if len(password) < 8:
        raise ValidationError("Password must be at least 8 characters long")
    if len(password) > 128:
        raise ValidationError("Password must be at most 128 characters long")
    if not any(ch.isalpha() for ch in password) or not any(ch.isdigit() for ch in password):
        raise ValidationError("Password must include at least one letter and one number")
    return password


def hash_password(password: str) -> str:
    """Hash a password with per-user random salt using standard-library scrypt."""
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dig_b64 = base64.b64encode(digest).decode("ascii")
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${salt_b64}${dig_b64}"


def verify_password(password: str, stored_hash: Optional[str]) -> bool:
    """Verify a password against a stored scrypt hash in constant time."""
    if not password or not stored_hash or not isinstance(stored_hash, str):
        # Execute dummy scrypt work so missing-hash paths match verification timing
        hmac.compare_digest(_DUMMY_SCRYPT_DIGEST, _DUMMY_SCRYPT_DIGEST)
        return False
    parts = stored_hash.split("$")
    if len(parts) != 6 or parts[0] != "scrypt":
        return False
    try:
        n_val = int(parts[1])
        r_val = int(parts[2])
        p_val = int(parts[3])
        salt = base64.b64decode(parts[4].encode("ascii"), validate=True)
        expected = base64.b64decode(parts[5].encode("ascii"), validate=True)
        computed = hashlib.scrypt(
            password.encode("utf-8"),
            salt=salt,
            n=n_val,
            r=r_val,
            p=p_val,
            maxmem=_SCRYPT_MAXMEM,
            dklen=len(expected),
        )
        return hmac.compare_digest(computed, expected)
    except Exception:
        return False


def _dummy_password_work(password: str) -> None:
    hashlib.scrypt(
        (password or "dummy").encode("utf-8"),
        salt=_DUMMY_SCRYPT_SALT,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=_SCRYPT_DKLEN,
    )


def normalize_project_slug(raw: str) -> str:
    """Normalize a project name or slug into a URL-safe lowercase slug."""
    cleaned = re.sub(r"[^a-z0-9]+", "-", (raw or "").strip().lower()).strip("-")
    return (cleaned[:64].strip("-") or "project")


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
        if slug is not None and not isinstance(slug, str):
            raise ValidationError("Organization slug must be a string")
        explicit_slug = slug.strip() if isinstance(slug, str) else ""
        base_slug = explicit_slug or clean_name.lower().replace(" ", "-")
        unique_slug = f"{base_slug}-{uuid.uuid4().hex[:6]}" if not explicit_slug else base_slug
        org = Organization(
            name=clean_name,
            org_id=org_id or f"org_{uuid.uuid4().hex[:16]}",
            slug=unique_slug,
            metadata=redact_secrets(metadata or {}),
        )
        try:
            with self._tx(conn) as tx_conn:
                existing = self._fetchone(
                    "SELECT org_id FROM organizations WHERE slug = ?",
                    (org.slug,),
                    conn=tx_conn,
                )
                if existing is not None:
                    raise TenantConflictError(
                        f"Organization slug {org.slug!r} already exists"
                    )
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
                    conn=tx_conn,
                )
                return org
        except (StorageError, TenantConflictError, ValidationError):
            raise
        except Exception as exc:
            msg = str(exc).lower()
            sqlstate = getattr(exc, "sqlstate", None)
            is_unique = sqlstate == "23505" or any(
                tok in msg for tok in ("unique", "duplicate key")
            )
            if is_unique and "org_id" not in msg and "organizations_pkey" not in msg:
                raise TenantConflictError(
                    f"Organization slug {org.slug!r} already exists"
                ) from exc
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

    def _row_to_user(self, row: Any) -> User:
        row_keys = set(row.keys()) if hasattr(row, "keys") else set()
        return User(
            user_id=row["user_id"],
            org_id=row["org_id"],
            email=row["email"],
            name=row["name"],
            role=row["role"],
            password_hash=row["password_hash"] if "password_hash" in row_keys else None,
            is_active=bool(row["is_active"]) if "is_active" in row_keys else True,
            email_verified=bool(row["email_verified"]) if "email_verified" in row_keys else False,
            last_login_at=_parse_dt(row["last_login_at"]) if "last_login_at" in row_keys else None,
            updated_at=_parse_dt(row["updated_at"]) if "updated_at" in row_keys else None,
            onboarding_step=(row["onboarding_step"] or "welcome") if "onboarding_step" in row_keys else "welcome",
            onboarding_completed=bool(row["onboarding_completed"]) if "onboarding_completed" in row_keys else False,
            created_at=_parse_dt(row["created_at"]) or datetime.now(timezone.utc),
        )

    def create_user(
        self,
        org_id: str,
        email: str,
        *,
        name: str = "",
        role: str = "member",
        password_hash: Optional[str] = None,
        is_active: bool = True,
        email_verified: bool = False,
        onboarding_step: str = "welcome",
        onboarding_completed: bool = False,
        conn: Any = None,
    ) -> User:
        clean_role = role.strip().lower()
        if clean_role not in USER_ROLES:
            raise StorageError(f"Unsupported user role: {role!r}")
        now = datetime.now(timezone.utc)
        user = User(
            email=email.strip().lower(),
            org_id=org_id,
            name=name.strip(),
            role=clean_role,
            password_hash=password_hash,
            is_active=bool(is_active),
            email_verified=bool(email_verified),
            updated_at=now,
            onboarding_step=onboarding_step,
            onboarding_completed=bool(onboarding_completed),
            created_at=now,
        )
        try:
            with self._tx(conn) as tx_conn:
                if self.get_organization(org_id, conn=tx_conn) is None:
                    raise StorageError(f"Unknown organization: {org_id}")
                self._exec(
                    """
                    INSERT INTO users (
                        user_id, org_id, email, name, role, password_hash,
                        is_active, email_verified, last_login_at, updated_at,
                        onboarding_step, onboarding_completed, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        user.user_id,
                        user.org_id,
                        user.email,
                        user.name,
                        user.role,
                        user.password_hash,
                        1 if user.is_active else 0,
                        1 if user.email_verified else 0,
                        None,
                        user.updated_at.isoformat() if user.updated_at else now.isoformat(),
                        user.onboarding_step,
                        1 if user.onboarding_completed else 0,
                        user.created_at.isoformat(),
                    ),
                    conn=tx_conn,
                )
                membership = OrganizationMembership(
                    organization_id=org_id,
                    user_id=user.user_id,
                    role=clean_role,
                    created_at=now,
                )
                self._exec(
                    """
                    INSERT INTO organization_memberships (
                        membership_id, organization_id, user_id, role, created_at
                    ) VALUES (?, ?, ?, ?, ?)
                    ON CONFLICT (organization_id, user_id) DO NOTHING
                    """,
                    (
                        membership.membership_id,
                        membership.organization_id,
                        membership.user_id,
                        membership.role,
                        membership.created_at.isoformat(),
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

    def get_user_by_email(
        self, email: str, *, conn: Any = None
    ) -> Optional[User]:
        clean = email.strip().lower()
        if not clean:
            return None
        row = self._fetchone(
            "SELECT * FROM users WHERE LOWER(email) = ?", (clean,), conn=conn
        )
        return self._row_to_user(row) if row is not None else None

    def get_user_by_id(
        self, user_id: str, *, conn: Any = None
    ) -> Optional[User]:
        row = self._fetchone(
            "SELECT * FROM users WHERE user_id = ?", (user_id,), conn=conn
        )
        return self._row_to_user(row) if row is not None else None

    def list_users(self, org_id: str) -> List[User]:
        rows = self._db.fetchall(
            """
            SELECT u.*, m.role AS membership_role
            FROM users u
            JOIN organization_memberships m ON m.user_id = u.user_id
            WHERE m.organization_id = ?
            ORDER BY u.created_at DESC
            """,
            (org_id,),
        )
        out: List[User] = []
        for r in rows:
            u = self._row_to_user(r)
            u.role = r["membership_role"] or u.role
            out.append(u)
        return out

    def get_membership(
        self, user_id: str, organization_id: str, *, conn: Any = None
    ) -> Optional[OrganizationMembership]:
        row = self._fetchone(
            """
            SELECT m.*, o.name AS org_name, o.slug AS org_slug
            FROM organization_memberships m
            JOIN organizations o ON o.org_id = m.organization_id
            WHERE m.user_id = ? AND m.organization_id = ?
            """,
            (user_id, organization_id),
            conn=conn,
        )
        if row is None:
            return None
        return OrganizationMembership(
            membership_id=row["membership_id"],
            organization_id=row["organization_id"],
            user_id=row["user_id"],
            role=row["role"],
            created_at=_parse_dt(row["created_at"]) or datetime.now(timezone.utc),
            organization_name=row["org_name"],
            organization_slug=row["org_slug"],
        )

    def list_user_memberships(
        self, user_id: str, *, conn: Any = None
    ) -> List[OrganizationMembership]:
        sql = """
            SELECT m.*, o.name AS org_name, o.slug AS org_slug
            FROM organization_memberships m
            JOIN organizations o ON o.org_id = m.organization_id
            WHERE m.user_id = ?
            ORDER BY m.created_at ASC
        """
        rows = (
            self._db.fetchall(sql, (user_id,), conn=conn)
            if conn is not None
            else self._db.fetchall(sql, (user_id,))
        )
        return [
            OrganizationMembership(
                membership_id=r["membership_id"],
                organization_id=r["organization_id"],
                user_id=r["user_id"],
                role=r["role"],
                created_at=_parse_dt(r["created_at"]) or datetime.now(timezone.utc),
                organization_name=r["org_name"],
                organization_slug=r["org_slug"],
            )
            for r in rows
        ]

    def update_user_onboarding(
        self,
        user_id: str,
        *,
        onboarding_step: Optional[str] = None,
        onboarding_completed: Optional[bool] = None,
        conn: Any = None,
    ) -> Optional[User]:
        assignments: List[str] = []
        params: List[Any] = []
        if onboarding_step is not None:
            assignments.append("onboarding_step = ?")
            params.append(onboarding_step.strip()[:64])
        if onboarding_completed is not None:
            assignments.append("onboarding_completed = ?")
            params.append(1 if onboarding_completed else 0)
        if not assignments:
            return self.get_user_by_id(user_id, conn=conn)
        assignments.append("updated_at = ?")
        params.append(datetime.now(timezone.utc).isoformat())
        params.append(user_id)
        with self._tx(conn) as tx_conn:
            affected = self._exec(
                f"UPDATE users SET {', '.join(assignments)} WHERE user_id = ?",
                params,
                conn=tx_conn,
            )
            if affected == 0:
                return None
            return self.get_user_by_id(user_id, conn=tx_conn)

    # --- Customer Signup, Login & User Sessions ---

    def signup_customer(
        self,
        *,
        email: str,
        password: str,
        name: str = "",
        organization_name: Optional[str] = None,
        ttl_hours: int = 24,
        request_id: Optional[str] = None,
        conn: Any = None,
    ) -> Tuple[str, UserSession, User, Organization, OrganizationMembership]:
        """Atomically create User, Organization, Owner membership, and UserSession (NO project or API key)."""
        clean_email = normalize_email(email)
        validate_password_policy(password)
        clean_name = (name or "").strip()[:120]
        pw_hash = hash_password(password)
        local_part = clean_email.split("@", 1)[0]
        org_title = (
            (organization_name or "").strip()
            or (f"{clean_name}'s Organization" if clean_name else f"{local_part}'s Organization")
        )[:120]

        with self._tx(conn) as tx_conn:
            if self.get_user_by_email(clean_email, conn=tx_conn) is not None:
                raise StorageError("An account with this email already exists")

            org = self.create_organization(name=org_title, conn=tx_conn)
            user = self.create_user(
                org.org_id,
                clean_email,
                name=clean_name,
                role="owner",
                password_hash=pw_hash,
                is_active=True,
                email_verified=False,
                onboarding_step="create_project",
                onboarding_completed=False,
                conn=tx_conn,
            )
            membership = self.get_membership(user.user_id, org.org_id, conn=tx_conn)
            if membership is None:
                raise StorageError("Failed to provision owner membership")

            raw_sess, sess = self.create_user_session(
                user.user_id,
                org.org_id,
                ttl_hours=ttl_hours,
                conn=tx_conn,
            )
            self.record_audit_log(
                tenant_id=org.org_id,
                actor_key_id=user.user_id,
                action="user.signed_up",
                resource_type="user",
                resource_id=user.user_id,
                request_id=request_id,
                details={"organization_id": org.org_id},
                conn=tx_conn,
            )
            self.record_audit_log(
                tenant_id=org.org_id,
                actor_key_id=user.user_id,
                action="organization.created",
                resource_type="organization",
                resource_id=org.org_id,
                request_id=request_id,
                conn=tx_conn,
            )
            return raw_sess, sess, user, org, membership

    def login_customer(
        self,
        *,
        email: str,
        password: str,
        previous_session_token: Optional[str] = None,
        ttl_hours: int = 24,
        request_id: Optional[str] = None,
        conn: Any = None,
    ) -> Tuple[Optional[str], Optional[UserSession], Optional[User], Optional[OrganizationMembership], str]:
        """Authenticate customer credentials, rotate any existing session, and issue a fresh UserSession."""
        clean_email = (email or "").strip().lower()
        if not clean_email or not password:
            _dummy_password_work(password or "invalid")
            return None, None, None, None, "invalid_credentials"

        user = self.get_user_by_email(clean_email, conn=conn)
        if user is None or not user.password_hash:
            _dummy_password_work(password)
            return None, None, None, None, "invalid_credentials"

        if not verify_password(password, user.password_hash):
            return None, None, None, None, "invalid_credentials"

        if not user.is_active:
            return None, None, None, None, "inactive"

        memberships = self.list_user_memberships(user.user_id, conn=conn)
        if not memberships:
            return None, None, None, None, "no_membership"

        active_mem = next(
            (m for m in memberships if m.organization_id == user.org_id),
            memberships[0],
        )
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat()

        with self._tx(conn) as tx_conn:
            if previous_session_token:
                self.revoke_user_session(previous_session_token, conn=tx_conn)
            self._exec(
                "UPDATE users SET last_login_at = ?, updated_at = ? WHERE user_id = ?",
                (now_iso, now_iso, user.user_id),
                conn=tx_conn,
            )
            user.last_login_at = now
            user.updated_at = now
            raw_sess, sess = self.create_user_session(
                user.user_id,
                active_mem.organization_id,
                ttl_hours=ttl_hours,
                conn=tx_conn,
            )
            self.record_audit_log(
                tenant_id=active_mem.organization_id,
                actor_key_id=user.user_id,
                action="user.logged_in",
                resource_type="user_session",
                resource_id=sess.session_id,
                request_id=request_id,
                conn=tx_conn,
            )
            return raw_sess, sess, user, active_mem, "ok"

    def create_user_session(
        self,
        user_id: str,
        active_org_id: str,
        *,
        active_project_id: Optional[str] = None,
        ttl_hours: int = 24,
        conn: Any = None,
    ) -> Tuple[str, UserSession]:
        """Create a hashed server-side user session + CSRF secret."""
        raw_token = f"adomo_usess_{secrets.token_urlsafe(32)}"
        token_hash = hash_api_key(raw_token)
        csrf_token = secrets.token_urlsafe(32)
        now = datetime.now(timezone.utc)
        expires_at = now + timedelta(hours=max(1, ttl_hours))
        sess = UserSession(
            user_id=user_id,
            active_org_id=active_org_id,
            active_project_id=active_project_id,
            session_token_hash=token_hash,
            csrf_token=csrf_token,
            created_at=now,
            expires_at=expires_at,
            last_seen_at=now,
        )
        with self._tx(conn) as tx_conn:
            self._exec(
                "DELETE FROM user_sessions WHERE user_id = ? AND (revoked = 1 OR expires_at < ?)",
                (user_id, now.isoformat()),
                conn=tx_conn,
            )
            self._exec(
                """
                INSERT INTO user_sessions (
                    session_id, session_token_hash, user_id, active_org_id,
                    active_project_id, csrf_token, created_at, expires_at, last_seen_at, revoked
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                """,
                (
                    sess.session_id,
                    sess.session_token_hash,
                    sess.user_id,
                    sess.active_org_id,
                    sess.active_project_id,
                    sess.csrf_token,
                    sess.created_at.isoformat(),
                    sess.expires_at.isoformat(),
                    sess.last_seen_at.isoformat() if sess.last_seen_at else now.isoformat(),
                ),
                conn=tx_conn,
            )
        return raw_token, sess

    def verify_user_session(
        self,
        raw_session_token: str,
        *,
        conn: Any = None,
        cleanup_invalid: bool = True,
    ) -> Optional[Tuple[UserSession, User, OrganizationMembership]]:
        """Verify an HttpOnly customer user session and ensure user and org membership are active."""
        if not raw_session_token or not raw_session_token.startswith("adomo_usess_"):
            return None
        row = self._fetchone(
            "SELECT * FROM user_sessions WHERE session_token_hash = ?",
            (hash_api_key(raw_session_token),),
            conn=conn,
        )
        if row is None:
            return None
        sess = UserSession(
            session_id=row["session_id"],
            session_token_hash=row["session_token_hash"],
            user_id=row["user_id"],
            active_org_id=row["active_org_id"],
            active_project_id=row["active_project_id"],
            csrf_token=row["csrf_token"],
            created_at=_parse_dt(row["created_at"]) or datetime.now(timezone.utc),
            expires_at=_parse_dt(row["expires_at"]) or datetime.now(timezone.utc),
            last_seen_at=_parse_dt(row["last_seen_at"]),
            revoked=bool(row["revoked"]),
        )
        if not sess.is_active:
            return None
        user = self.get_user_by_id(sess.user_id, conn=conn)
        if user is None or not user.is_active:
            if cleanup_invalid:
                self.revoke_user_session(raw_session_token, conn=conn)
            return None
        membership = self.get_membership(user.user_id, sess.active_org_id, conn=conn)
        if membership is None:
            if cleanup_invalid:
                self.revoke_user_session(raw_session_token, conn=conn)
            return None
        return sess, user, membership

    def update_user_session_context(
        self,
        session_id: str,
        *,
        user_id: str,
        active_org_id: Any = _UNSET,
        active_project_id: Any = _UNSET,
        conn: Any = None,
    ) -> bool:
        assignments: List[str] = []
        params: List[Any] = []
        if active_org_id is not _UNSET:
            assignments.append("active_org_id = ?")
            params.append(active_org_id)
        if active_project_id is not _UNSET:
            assignments.append("active_project_id = ?")
            params.append(active_project_id)
        if not assignments:
            return True
        assignments.append("last_seen_at = ?")
        params.append(datetime.now(timezone.utc).isoformat())
        params.extend([session_id, user_id])
        affected = self._exec(
            f"UPDATE user_sessions SET {', '.join(assignments)} WHERE session_id = ? AND user_id = ? AND revoked = 0",
            params,
            conn=conn,
        )
        return affected > 0

    def revoke_user_session(
        self, raw_session_token: str, *, conn: Any = None
    ) -> bool:
        if not raw_session_token:
            return False
        affected = self._exec(
            "UPDATE user_sessions SET revoked = 1 WHERE session_token_hash = ?",
            (hash_api_key(raw_session_token),),
            conn=conn,
        )
        return affected > 0

    def revoke_all_user_sessions(
        self, user_id: str, *, conn: Any = None
    ) -> int:
        return self._exec(
            "UPDATE user_sessions SET revoked = 1 WHERE user_id = ?",
            (user_id,),
            conn=conn,
        )

    def list_organization_members(
        self, org_id: str, *, conn: Any = None
    ) -> List[Dict[str, Any]]:
        sql = """
            SELECT m.membership_id, m.organization_id, m.user_id, m.role, m.created_at AS joined_at,
                   u.email, u.name, u.is_active
            FROM organization_memberships m
            JOIN users u ON u.user_id = m.user_id
            WHERE m.organization_id = ?
            ORDER BY m.created_at ASC
        """
        rows = (
            self._db.fetchall(sql, (org_id,), conn=conn)
            if conn is not None
            else self._db.fetchall(sql, (org_id,))
        )
        return [
            {
                "membership_id": r["membership_id"],
                "organization_id": r["organization_id"],
                "user_id": r["user_id"],
                "role": r["role"],
                "email": r["email"],
                "name": r["name"],
                "is_active": bool(r["is_active"]),
                "joined_at": r["joined_at"],
            }
            for r in rows
        ]

    def switch_active_organization(
        self,
        *,
        user_id: str,
        session_id: str,
        organization_id: str,
        request_id: Optional[str] = None,
        conn: Any = None,
    ) -> Optional[OrganizationMembership]:
        """Switch active organization for a user session strictly after verifying membership."""
        with self._tx(conn) as tx_conn:
            membership = self.get_membership(user_id, organization_id, conn=tx_conn)
            if membership is None:
                return None
            updated = self.update_user_session_context(
                session_id,
                user_id=user_id,
                active_org_id=organization_id,
                active_project_id=None,
                conn=tx_conn,
            )
            if not updated:
                return None
            self.record_audit_log(
                tenant_id=organization_id,
                actor_key_id=user_id,
                action="organization.switched",
                resource_type="organization",
                resource_id=organization_id,
                request_id=request_id,
                conn=tx_conn,
            )
            return membership

    # --- Projects ---

    def _resolve_unique_project_slug(
        self,
        tenant_id: str,
        *,
        explicit_slug: Optional[str],
        name: str,
        auto_slug: bool,
        exclude_project_id: Optional[str] = None,
        conn: Any = None,
    ) -> str:
        if explicit_slug is not None and explicit_slug.strip() != "":
            candidate = normalize_project_slug(explicit_slug)
            if exclude_project_id:
                existing = self._fetchone(
                    "SELECT project_id FROM projects WHERE tenant_id = ? AND slug = ? AND project_id != ?",
                    (tenant_id, candidate, exclude_project_id),
                    conn=conn,
                )
            else:
                existing = self._fetchone(
                    "SELECT project_id FROM projects WHERE tenant_id = ? AND slug = ?",
                    (tenant_id, candidate),
                    conn=conn,
                )
            if existing is not None:
                raise TenantConflictError(
                    f"Project slug {candidate!r} already exists in this organization"
                )
            return candidate
        if not auto_slug:
            return ""
        base = normalize_project_slug(name)
        candidate = base
        for idx in range(1, 20):
            row = self._fetchone(
                "SELECT project_id FROM projects WHERE tenant_id = ? AND slug = ?",
                (tenant_id, candidate),
                conn=conn,
            )
            if row is None:
                return candidate
            suffix = f"-{idx + 1}" if idx < 10 else f"-{uuid.uuid4().hex[:4]}"
            candidate = f"{base[:64 - len(suffix)]}{suffix}"
        return f"{base[:55]}-{uuid.uuid4().hex[:8]}"

    def count_projects(self, tenant_id: str, *, conn: Any = None) -> int:
        """Return the number of projects currently belonging to `tenant_id`."""
        row = self._fetchone(
            "SELECT COUNT(*) AS cnt FROM projects WHERE tenant_id = ?",
            (tenant_id,),
            conn=conn,
        )
        return int(row["cnt"] or 0) if row is not None else 0

    def create_project(
        self,
        name: str,
        *,
        project_id: Optional[str] = None,
        tenant_id: Optional[str] = None,
        slug: Optional[str] = None,
        owner_id: Optional[str] = None,
        environment: str = "production",
        language: str = "python",
        retention_days: Optional[int] = None,
        capture_content_allowed: bool = False,
        max_logical_requests: Optional[int] = None,
        max_reported_tokens: Optional[int] = None,
        max_projects_per_org: Optional[int] = None,
        metadata: Optional[Dict[str, Any]] = None,
        auto_slug: bool = False,
        conn: Any = None,
    ) -> Project:
        """Create and persist a new tenant-scoped project."""
        clean_name = name.strip()
        if not clean_name:
            raise ValidationError("Project name must be non-empty")
        clean_env = (environment or "production").strip()[:64] or "production"
        clean_lang = (language or "python").strip().lower()[:32] or "python"
        for label, qval in (
            ("max_logical_requests", max_logical_requests),
            ("max_reported_tokens", max_reported_tokens),
            ("max_projects_per_org", max_projects_per_org),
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
                        name=f"{clean_name} Org", conn=tx_conn
                    )
                    effective_tenant = org.org_id
                else:
                    self.ensure_organization(effective_tenant, conn=tx_conn)

                if max_projects_per_org is not None:
                    # Serialize concurrent project creation per organization on PostgreSQL
                    # without taking FOR UPDATE on `organizations` (which conflicts with
                    # FOR KEY SHARE FK checks from user_sessions / organization_memberships).
                    if self._db.dialect == "postgres":
                        self._fetchone(
                            "SELECT pg_advisory_xact_lock(hashtextextended(?, 0))",
                            (f"adomo:project_limit:{effective_tenant}",),
                            conn=tx_conn,
                        )
                    existing_count = self.count_projects(effective_tenant, conn=tx_conn)
                    if existing_count >= max_projects_per_org:
                        raise TenantConflictError(
                            f"Organization project limit reached ({max_projects_per_org})"
                        )

                resolved_slug = self._resolve_unique_project_slug(
                    effective_tenant,
                    explicit_slug=slug,
                    name=clean_name,
                    auto_slug=auto_slug,
                    conn=tx_conn,
                )
                now = datetime.now(timezone.utc)
                kwargs: Dict[str, Any] = {
                    "name": clean_name,
                    "tenant_id": effective_tenant,
                    "slug": resolved_slug,
                    "owner_id": owner_id,
                    "environment": clean_env,
                    "language": clean_lang,
                    "retention_days": retention_days,
                    "capture_content_allowed": capture_content_allowed,
                    "max_logical_requests": max_logical_requests,
                    "max_reported_tokens": max_reported_tokens,
                    "updated_at": now,
                    "created_at": now,
                    "metadata": redact_secrets(metadata or {}),
                }
                if project_id is not None:
                    kwargs["project_id"] = project_id
                proj = Project(**kwargs)

                self._exec(
                    """
                    INSERT INTO projects
                        (project_id, tenant_id, name, slug, owner_id, environment,
                         language, retention_days, capture_content_allowed,
                         max_logical_requests, max_reported_tokens, updated_at, created_at, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proj.project_id,
                        proj.tenant_id,
                        proj.name,
                        resolved_slug,
                        proj.owner_id,
                        proj.environment,
                        proj.language,
                        proj.retention_days,
                        1 if proj.capture_content_allowed else 0,
                        proj.max_logical_requests,
                        proj.max_reported_tokens,
                        proj.updated_at.isoformat() if proj.updated_at else now.isoformat(),
                        proj.created_at.isoformat(),
                        json.dumps(proj.metadata, default=str),
                    ),
                    conn=tx_conn,
                )
                proj.slug = resolved_slug
                return proj
        except (StorageError, TenantConflictError, ValidationError):
            raise
        except Exception as exc:
            msg = str(exc).lower()
            if "unique" in msg or "duplicate" in msg:
                raise TenantConflictError("Project slug already exists in this organization") from exc
            raise StorageError(
                f"Failed to create project: {sanitize_error_message(exc)}"
            ) from exc

    def _row_to_project(self, row: Any) -> Project:
        meta = json.loads(row["metadata"]) if row["metadata"] else {}
        row_keys = set(row.keys()) if hasattr(row, "keys") else set()
        max_req = row["max_logical_requests"] if "max_logical_requests" in row_keys else None
        max_tok = row["max_reported_tokens"] if "max_reported_tokens" in row_keys else None
        lang = (row["language"] or "python") if "language" in row_keys else "python"
        upd_at = _parse_dt(row["updated_at"]) if "updated_at" in row_keys else None
        return Project(
            project_id=row["project_id"],
            tenant_id=row["tenant_id"] or "org_default",
            name=row["name"],
            slug=row["slug"],
            owner_id=row["owner_id"],
            environment=row["environment"] or "production",
            language=lang,
            retention_days=row["retention_days"],
            capture_content_allowed=bool(row["capture_content_allowed"]),
            max_logical_requests=int(max_req) if max_req is not None else None,
            max_reported_tokens=int(max_tok) if max_tok is not None else None,
            updated_at=upd_at,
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

        assignments.append("updated_at = ?")
        params.append(datetime.now(timezone.utc).isoformat())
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

    def update_project(
        self,
        project_id: str,
        *,
        tenant_id: str,
        name: Optional[str] = None,
        slug: Optional[str] = None,
        environment: Optional[str] = None,
        language: Optional[str] = None,
        retention_days: Any = _UNSET,
        capture_content_allowed: Optional[bool] = None,
        max_logical_requests: Any = _UNSET,
        max_reported_tokens: Any = _UNSET,
        conn: Any = None,
    ) -> Optional[Project]:
        """Update project identity, environment, language, or policy fields within strict tenant scope."""
        assignments: List[str] = []
        params: List[Any] = []

        if name is not None:
            clean_name = name.strip()
            if not clean_name:
                raise ValidationError("Project name must be non-empty")
            assignments.append("name = ?")
            params.append(clean_name[:120])

        if language is not None:
            clean_lang = language.strip().lower()
            if not clean_lang:
                raise ValidationError("language must be a non-empty string")
            assignments.append("language = ?")
            params.append(clean_lang[:32])

        if environment is not None:
            clean_env = environment.strip()
            if not clean_env:
                raise ValidationError("environment must be a non-empty string")
            assignments.append("environment = ?")
            params.append(clean_env[:64])

        if retention_days is not _UNSET:
            if retention_days is not None:
                if isinstance(retention_days, bool) or not isinstance(retention_days, int) or retention_days < 0:
                    raise ValidationError("retention_days must be a non-negative integer or None")
            assignments.append("retention_days = ?")
            params.append(retention_days)

        if capture_content_allowed is not None:
            assignments.append("capture_content_allowed = ?")
            params.append(1 if capture_content_allowed else 0)

        for col, qval in (
            ("max_logical_requests", max_logical_requests),
            ("max_reported_tokens", max_reported_tokens),
        ):
            if qval is not _UNSET:
                if qval is not None:
                    if isinstance(qval, bool) or not isinstance(qval, int) or qval <= 0:
                        raise ValidationError(f"{col} must be a positive integer or None")
                assignments.append(f"{col} = ?")
                params.append(qval)

        with self._tx(conn) as tx_conn:
            if slug is not None:
                clean_slug = self._resolve_unique_project_slug(
                    tenant_id,
                    explicit_slug=slug,
                    name=name or "project",
                    auto_slug=False,
                    exclude_project_id=project_id,
                    conn=tx_conn,
                )
                assignments.append("slug = ?")
                params.append(clean_slug)

            if not assignments:
                return self.get_project(project_id, tenant_id=tenant_id, conn=tx_conn)

            assignments.append("updated_at = ?")
            params.append(datetime.now(timezone.utc).isoformat())
            params.extend([project_id, tenant_id])
            affected = self._exec(
                f"UPDATE projects SET {', '.join(assignments)} WHERE project_id = ? AND tenant_id = ?",
                params,
                conn=tx_conn,
            )
            if affected == 0:
                return None
            return self.get_project(project_id, tenant_id=tenant_id, conn=tx_conn)

    def delete_project(
        self,
        project_id: str,
        *,
        tenant_id: str,
        conn: Any = None,
    ) -> bool:
        """Atomically delete a project and its scoped keys, sessions, and cloud telemetry."""
        with self._tx(conn) as tx_conn:
            existing = self.get_project(project_id, tenant_id=tenant_id, conn=tx_conn)
            if existing is None:
                return False
            self._exec(
                "UPDATE user_sessions SET active_project_id = NULL WHERE active_project_id = ?",
                (project_id,),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM dashboard_sessions WHERE project_id = ? AND tenant_id = ?",
                (project_id, tenant_id),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM project_sdk_verifications WHERE project_id = ? AND tenant_id = ?",
                (project_id, tenant_id),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM api_keys WHERE project_id = ? AND tenant_id = ?",
                (project_id, tenant_id),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM unified_events WHERE tenant_id = ? AND project_id = ?",
                (tenant_id, project_id),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM detections WHERE tenant_id = ? AND project_id = ?",
                (tenant_id, project_id),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM optimization_records WHERE tenant_id = ? AND project_id = ?",
                (tenant_id, project_id),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM usage_ledger WHERE project_id = ?",
                (project_id,),
                conn=tx_conn,
            )
            self._exec(
                "DELETE FROM sdk_event_counters WHERE project_id = ?",
                (project_id,),
                conn=tx_conn,
            )
            affected = self._exec(
                "DELETE FROM projects WHERE project_id = ? AND tenant_id = ?",
                (project_id, tenant_id),
                conn=tx_conn,
            )
            return affected > 0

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

    def verify_api_key(
        self,
        raw_key: str,
        *,
        update_last_used: bool = True,
        conn: Any = None,
    ) -> Optional[APIKeyRecord]:
        """Verify an incoming API key using constant-time digest comparison and expiry checks."""
        if not raw_key or not raw_key.startswith(ACCEPTED_KEY_PREFIXES):
            return None
        candidate_hash = hash_api_key(raw_key)
        row = self._fetchone(
            "SELECT * FROM api_keys WHERE key_hash = ?", (candidate_hash,), conn=conn
        )
        if row is None:
            return None
        record = self._row_to_key(row)
        if record.revoked or record.is_expired:
            return None
        if not hmac.compare_digest(record.key_hash, candidate_hash):
            return None
        if update_last_used:
            now = datetime.now(timezone.utc)
            last_used = record.last_used_at
            if last_used is None or (now - last_used).total_seconds() >= 300.0:
                now_iso = now.isoformat()
                self._exec(
                    "UPDATE api_keys SET last_used_at = ? WHERE key_id = ?",
                    (now_iso, record.key_id),
                    conn=conn,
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
        self,
        raw_session_token: str,
        *,
        cleanup_invalid: bool = True,
        conn: Any = None,
    ) -> Optional[Tuple[DashboardSession, APIKeyRecord]]:
        """Verify an HttpOnly session token and ensure its backing API key remains active."""
        if not raw_session_token or not raw_session_token.startswith("adomo_sess_"):
            return None
        row = self._fetchone(
            "SELECT * FROM dashboard_sessions WHERE session_token_hash = ?",
            (hash_api_key(raw_session_token),),
            conn=conn,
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
        key_rec = self.get_api_key(
            sess.key_id,
            project_id=sess.project_id,
            tenant_id=sess.tenant_id,
            conn=conn,
        )
        if key_rec is None or not key_rec.is_active:
            if cleanup_invalid:
                self.revoke_dashboard_session(raw_session_token, conn=conn)
            return None
        return sess, key_rec

    def revoke_dashboard_session(
        self, raw_session_token: str, *, conn: Any = None
    ) -> bool:
        if not raw_session_token:
            return False
        affected = self._exec(
            "UPDATE dashboard_sessions SET revoked = 1 WHERE session_token_hash = ?",
            (hash_api_key(raw_session_token),),
            conn=conn,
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

    # --- Real SDK Connection Verification ---

    def record_sdk_verification(
        self,
        *,
        tenant_id: str,
        project_id: str,
        key_id: Optional[str] = None,
        sdk_name: str = "ecotrace-python",
        sdk_version: str = "",
        environment: str = "",
        source: str = "sdk_verify",
        metadata: Optional[Dict[str, Any]] = None,
        conn: Any = None,
    ) -> Dict[str, Any]:
        """Record a genuine authenticated SDK handshake or telemetry verification signal."""
        now_iso = datetime.now(timezone.utc).isoformat()
        vid = f"verif_{uuid.uuid4().hex[:16]}"
        clean_sdk = str(sdk_name or "ecotrace-python").strip()[:64] or "ecotrace-python"
        clean_ver = str(sdk_version or "").strip()[:32]
        clean_env = str(environment or "").strip()[:32]
        clean_src = str(source or "sdk_verify").strip()[:32] or "sdk_verify"
        meta_json = json.dumps(metadata or {}, default=str)
        with self._tx(conn) as tx_conn:
            self._exec(
                """
                INSERT INTO project_sdk_verifications (
                    verification_id, tenant_id, project_id, key_id,
                    sdk_name, sdk_version, environment, source,
                    status, verified_at, last_seen_at, last_error, metadata_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'connected', ?, ?, '', ?)
                ON CONFLICT (project_id) DO UPDATE SET
                    key_id = COALESCE(excluded.key_id, project_sdk_verifications.key_id),
                    sdk_name = CASE WHEN excluded.sdk_name != '' THEN excluded.sdk_name ELSE project_sdk_verifications.sdk_name END,
                    sdk_version = CASE WHEN excluded.sdk_version != '' THEN excluded.sdk_version ELSE project_sdk_verifications.sdk_version END,
                    environment = CASE WHEN excluded.environment != '' THEN excluded.environment ELSE project_sdk_verifications.environment END,
                    source = excluded.source,
                    status = 'connected',
                    verified_at = CASE WHEN project_sdk_verifications.verified_at = '' THEN excluded.verified_at ELSE project_sdk_verifications.verified_at END,
                    last_seen_at = excluded.last_seen_at,
                    last_error = '',
                    metadata_json = excluded.metadata_json
                """,
                (
                    vid,
                    tenant_id,
                    project_id,
                    key_id,
                    clean_sdk,
                    clean_ver,
                    clean_env,
                    clean_src,
                    now_iso,
                    now_iso,
                    meta_json,
                ),
                conn=tx_conn,
            )
            return self.get_project_connection_status(
                project_id, tenant_id=tenant_id, conn=tx_conn
            )

    def record_sdk_connection_error(
        self,
        *,
        tenant_id: str,
        project_id: str,
        error_message: str,
        key_id: Optional[str] = None,
        conn: Any = None,
    ) -> Dict[str, Any]:
        """Record a sanitized connection diagnostic failure without fabricating verification."""
        now_iso = datetime.now(timezone.utc).isoformat()
        vid = f"verif_{uuid.uuid4().hex[:16]}"
        safe_err = sanitize_error_message(error_message or "Connection error")[:240]
        with self._tx(conn) as tx_conn:
            self._exec(
                """
                INSERT INTO project_sdk_verifications (
                    verification_id, tenant_id, project_id, key_id,
                    sdk_name, sdk_version, environment, source,
                    status, verified_at, last_seen_at, last_error, metadata_json
                ) VALUES (?, ?, ?, ?, 'ecotrace-python', '', '', 'diagnostic', 'connection_error', '', ?, ?, '{}')
                ON CONFLICT (project_id) DO UPDATE SET
                    status = 'connection_error',
                    last_seen_at = excluded.last_seen_at,
                    last_error = excluded.last_error
                """,
                (vid, tenant_id, project_id, key_id, now_iso, safe_err),
                conn=tx_conn,
            )
            return self.get_project_connection_status(
                project_id, tenant_id=tenant_id, conn=tx_conn
            )

    def get_project_connection_status(
        self,
        project_id: str,
        *,
        tenant_id: Optional[str] = None,
        conn: Any = None,
    ) -> Dict[str, Any]:
        """Compute trustworthy project connection status strictly from verification & active key state."""
        proj = self.get_project(project_id, tenant_id=tenant_id, conn=conn)
        if proj is None:
            return {
                "project_id": project_id,
                "status": "not_connected",
                "connected": False,
                "last_connected_at": None,
                "verified_at": None,
                "active_key_count": 0,
                "sdk_name": None,
                "sdk_version": None,
                "environment": None,
                "source": None,
                "last_error": None,
            }
        now_iso = datetime.now(timezone.utc).isoformat()
        cnt_row = self._fetchone(
            "SELECT COUNT(*) AS cnt FROM api_keys "
            "WHERE project_id = ? AND tenant_id = ? AND revoked_at IS NULL "
            "AND (expires_at IS NULL OR expires_at > ?)",
            (proj.project_id, proj.tenant_id, now_iso),
            conn=conn,
        )
        active_key_count = int(cnt_row["cnt"]) if cnt_row else 0
        row = self._fetchone(
            "SELECT * FROM project_sdk_verifications WHERE project_id = ? AND tenant_id = ?",
            (proj.project_id, proj.tenant_id),
            conn=conn,
        )
        if row is not None and row["status"] == "connection_error":
            return {
                "project_id": proj.project_id,
                "status": "connection_error",
                "connected": False,
                "last_connected_at": row["verified_at"] or None,
                "verified_at": row["verified_at"] or None,
                "active_key_count": active_key_count,
                "sdk_name": row["sdk_name"] or None,
                "sdk_version": row["sdk_version"] or None,
                "environment": row["environment"] or proj.environment,
                "source": row["source"] or None,
                "last_error": row["last_error"] or "Connection error",
            }
        if row is not None and row["status"] == "connected" and row["verified_at"]:
            return {
                "project_id": proj.project_id,
                "status": "connected",
                "connected": True,
                "last_connected_at": row["last_seen_at"] or row["verified_at"],
                "verified_at": row["verified_at"],
                "active_key_count": active_key_count,
                "sdk_name": row["sdk_name"] or None,
                "sdk_version": row["sdk_version"] or None,
                "environment": row["environment"] or proj.environment,
                "source": row["source"] or None,
                "last_error": None,
            }
        status = "waiting_for_event" if active_key_count > 0 else "not_connected"
        return {
            "project_id": proj.project_id,
            "status": status,
            "connected": False,
            "last_connected_at": None,
            "verified_at": None,
            "active_key_count": active_key_count,
            "sdk_name": None,
            "sdk_version": None,
            "environment": proj.environment,
            "source": None,
            "last_error": None,
        }

    def close(self) -> None:
        if self._owns_db:
            self._db.close()
