"""SQLite-backed Project and API key management store (Milestone M6)."""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
import sqlite3
import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ecotrace.exceptions import StorageError
from ecotrace.platform.models import APIKeyRecord, Project

_CREATE_PROJECTS = """
CREATE TABLE IF NOT EXISTS projects (
    project_id              TEXT PRIMARY KEY,
    name                    TEXT NOT NULL,
    slug                    TEXT NOT NULL,
    owner_id                TEXT,
    retention_days          INTEGER,
    capture_content_allowed INTEGER NOT NULL DEFAULT 0,
    created_at              TEXT NOT NULL,
    metadata                TEXT DEFAULT '{}'
);
"""

_CREATE_API_KEYS = """
CREATE TABLE IF NOT EXISTS api_keys (
    key_id       TEXT PRIMARY KEY,
    project_id   TEXT NOT NULL,
    name         TEXT NOT NULL,
    key_prefix   TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    scopes       TEXT NOT NULL,
    revoked      INTEGER NOT NULL DEFAULT 0,
    created_at   TEXT NOT NULL,
    last_used_at TEXT,
    FOREIGN KEY (project_id) REFERENCES projects(project_id) ON DELETE CASCADE
);
"""

_INDEX_PLATFORM = [
    "CREATE INDEX IF NOT EXISTS idx_api_keys_project ON api_keys(project_id);",
    "CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);",
]


def _hash_api_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


class PlatformStore:
    """Thread-safe persistence for EcoTrace projects and hashed API keys."""

    def __init__(self, db_path: str = "ecotrace.db") -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        try:
            self._conn = sqlite3.connect(db_path, check_same_thread=False)
            self._conn.row_factory = sqlite3.Row
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(_CREATE_PROJECTS)
            self._conn.execute(_CREATE_API_KEYS)
            for stmt in _INDEX_PLATFORM:
                self._conn.execute(stmt)
            self._conn.commit()
        except sqlite3.Error as exc:
            raise StorageError(f"Failed to initialize PlatformStore: {exc}") from exc

    def create_project(
        self,
        name: str,
        *,
        project_id: Optional[str] = None,
        slug: Optional[str] = None,
        owner_id: Optional[str] = None,
        retention_days: Optional[int] = None,
        capture_content_allowed: bool = False,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Project:
        """Create and persist a new project."""
        kwargs: Dict[str, Any] = {
            "name": name,
            "slug": slug or "",
            "owner_id": owner_id,
            "retention_days": retention_days,
            "capture_content_allowed": capture_content_allowed,
            "metadata": metadata or {},
        }
        if project_id is not None:
            kwargs["project_id"] = project_id
        proj = Project(**kwargs)

        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO projects
                        (project_id, name, slug, owner_id, retention_days,
                         capture_content_allowed, created_at, metadata)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        proj.project_id,
                        proj.name,
                        proj.slug,
                        proj.owner_id,
                        proj.retention_days,
                        1 if proj.capture_content_allowed else 0,
                        proj.created_at.isoformat(),
                        json.dumps(proj.metadata, default=str),
                    ),
                )
                self._conn.commit()
                return proj
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to create project: {exc}") from exc

    def _row_to_project(self, row: sqlite3.Row) -> Project:
        meta = json.loads(row["metadata"]) if row["metadata"] else {}
        return Project(
            project_id=row["project_id"],
            name=row["name"],
            slug=row["slug"],
            owner_id=row["owner_id"],
            retention_days=row["retention_days"],
            capture_content_allowed=bool(row["capture_content_allowed"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            metadata=meta if isinstance(meta, dict) else {},
        )

    def get_project(self, project_id: str) -> Optional[Project]:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM projects WHERE project_id = ?", (project_id,)
            ).fetchone()
            return self._row_to_project(row) if row is not None else None

    def list_projects(self, owner_id: Optional[str] = None) -> List[Project]:
        with self._lock:
            if owner_id is not None:
                rows = self._conn.execute(
                    "SELECT * FROM projects WHERE owner_id = ? ORDER BY created_at DESC",
                    (owner_id,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM projects ORDER BY created_at DESC"
                ).fetchall()
            return [self._row_to_project(r) for r in rows]

    def issue_api_key(
        self,
        project_id: str,
        name: str = "default",
        scopes: Sequence[str] = ("read", "write", "admin"),
    ) -> Tuple[str, APIKeyRecord]:
        """Generate a new API key for a project; returns (raw_secret_key, record)."""
        if self.get_project(project_id) is None:
            raise StorageError(f"Unknown project: {project_id}")

        raw_key = f"eco_{secrets.token_urlsafe(32)}"
        prefix = raw_key[:12]
        key_hash = _hash_api_key(raw_key)
        record = APIKeyRecord(
            project_id=project_id,
            name=name,
            key_prefix=prefix,
            key_hash=key_hash,
            scopes=list(scopes),
        )

        with self._lock:
            try:
                self._conn.execute(
                    """
                    INSERT INTO api_keys
                        (key_id, project_id, name, key_prefix, key_hash,
                         scopes, revoked, created_at, last_used_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        record.key_id,
                        record.project_id,
                        record.name,
                        record.key_prefix,
                        record.key_hash,
                        json.dumps(record.scopes),
                        0,
                        record.created_at.isoformat(),
                        None,
                    ),
                )
                self._conn.commit()
                return raw_key, record
            except sqlite3.Error as exc:
                raise StorageError(f"Failed to issue API key: {exc}") from exc

    def _row_to_key(self, row: sqlite3.Row) -> APIKeyRecord:
        scopes = json.loads(row["scopes"]) if row["scopes"] else []
        last_used = (
            datetime.fromisoformat(row["last_used_at"])
            if row["last_used_at"]
            else None
        )
        return APIKeyRecord(
            key_id=row["key_id"],
            project_id=row["project_id"],
            name=row["name"],
            key_prefix=row["key_prefix"],
            key_hash=row["key_hash"],
            scopes=scopes if isinstance(scopes, list) else [],
            revoked=bool(row["revoked"]),
            created_at=datetime.fromisoformat(row["created_at"]),
            last_used_at=last_used,
        )

    def verify_api_key(self, raw_key: str) -> Optional[APIKeyRecord]:
        """Verify an incoming API key using constant-time digest comparison."""
        if not raw_key or not raw_key.startswith("eco_"):
            return None
        candidate_hash = _hash_api_key(raw_key)
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM api_keys WHERE key_hash = ?", (candidate_hash,)
            ).fetchone()
            if row is None:
                return None
            record = self._row_to_key(row)
            if record.revoked:
                return None
            if not hmac.compare_digest(record.key_hash, candidate_hash):
                return None
            now_iso = datetime.now(timezone.utc).isoformat()
            self._conn.execute(
                "UPDATE api_keys SET last_used_at = ? WHERE key_id = ?",
                (now_iso, record.key_id),
            )
            self._conn.commit()
            record.last_used_at = datetime.fromisoformat(now_iso)
            return record

    def list_api_keys(self, project_id: str) -> List[APIKeyRecord]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM api_keys WHERE project_id = ? ORDER BY created_at DESC",
                (project_id,),
            ).fetchall()
            return [self._row_to_key(r) for r in rows]

    def revoke_api_key(self, key_id: str, project_id: str) -> bool:
        """Revoke an API key only if it belongs to `project_id`."""
        with self._lock:
            cur = self._conn.execute(
                "UPDATE api_keys SET revoked = 1 WHERE key_id = ? AND project_id = ?",
                (key_id, project_id),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def close(self) -> None:
        with self._lock:
            self._conn.close()
