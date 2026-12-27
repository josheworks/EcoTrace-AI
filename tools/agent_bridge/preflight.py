"""Git worktree safety preflight and path-scope enforcement."""

from __future__ import annotations

import fnmatch
import subprocess
from pathlib import Path, PurePosixPath
from typing import Sequence

from tools.agent_bridge.models import (
    BridgeTask,
    PreflightError,
    PreflightResult,
    WorktreeStatus,
)
from tools.agent_bridge.redaction import redact_text


def _run_git(worktree_path: Path, *args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(worktree_path), *args],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise PreflightError(f"Failed to invoke git: {redact_text(str(exc))}") from exc

    if proc.returncode != 0:
        detail = redact_text((proc.stderr or proc.stdout).strip())
        raise PreflightError(f"git {' '.join(args)} failed: {detail}")
    return proc.stdout


def inspect_worktree(worktree_path: Path) -> WorktreeStatus:
    """Inspect git root, branch, HEAD SHA, and cleanliness without mutating anything."""
    resolved = worktree_path.resolve()
    if not resolved.exists() or not resolved.is_dir():
        raise PreflightError(f"Worktree path does not exist or is not a directory: {resolved}")

    repo_root = _run_git(resolved, "rev-parse", "--show-toplevel").strip()
    branch = _run_git(resolved, "branch", "--show-current").strip()
    head_sha = _run_git(resolved, "rev-parse", "HEAD").strip()
    porcelain = _run_git(resolved, "status", "--porcelain=v1", "-uall")
    dirty_entries = tuple(line for line in porcelain.splitlines() if line.strip())

    return WorktreeStatus(
        worktree_path=str(resolved),
        repo_root=repo_root,
        branch=branch,
        head_sha=head_sha,
        is_clean=len(dirty_entries) == 0,
        dirty_entries=dirty_entries,
    )


def _normalize_rel_path(rel_path: str) -> str:
    raw = rel_path.strip().replace("\\", "/")
    if not raw or raw.startswith("/"):
        raise PreflightError(f"Path must be repository-relative, got: {rel_path!r}")
    parts = PurePosixPath(raw).parts
    if ".." in parts:
        raise PreflightError(f"Path traversal is not permitted: {rel_path!r}")
    normalized = "/".join(part for part in parts if part not in ("", "."))
    if not normalized:
        raise PreflightError(f"Empty normalized path from: {rel_path!r}")
    return normalized


def _matches_scope_pattern(rel_path: str, pattern: str) -> bool:
    norm_pattern = pattern.strip().strip("`").replace("\\", "/").lstrip("./")
    if not norm_pattern:
        return False

    # Directory prefix syntax: dir/** or dir/
    if norm_pattern.endswith("/**"):
        prefix = norm_pattern[:-3].rstrip("/")
        return rel_path == prefix or rel_path.startswith(f"{prefix}/")
    if norm_pattern.endswith("/"):
        prefix = norm_pattern.rstrip("/")
        return rel_path == prefix or rel_path.startswith(f"{prefix}/")

    if any(ch in norm_pattern for ch in ("*", "?", "[")):
        return fnmatch.fnmatch(rel_path, norm_pattern)

    return rel_path == norm_pattern or rel_path.startswith(f"{norm_pattern}/")


def is_path_allowed(
    rel_path: str,
    allowed_paths: Sequence[str],
    forbidden_paths: Sequence[str],
) -> bool:
    """Return True only if rel_path matches allowed_paths and no forbidden_paths."""
    normalized = _normalize_rel_path(rel_path)
    if any(_matches_scope_pattern(normalized, pat) for pat in forbidden_paths):
        return False
    return any(_matches_scope_pattern(normalized, pat) for pat in allowed_paths)


def validate_changed_paths(
    changed_paths: Sequence[str],
    allowed_paths: Sequence[str],
    forbidden_paths: Sequence[str],
) -> list[str]:
    """Return list of out-of-scope or forbidden path error messages."""
    errors: list[str] = []
    for path in changed_paths:
        try:
            allowed = is_path_allowed(path, allowed_paths, forbidden_paths)
        except PreflightError as exc:
            errors.append(str(exc))
            continue
        if not allowed:
            errors.append(
                f"Changed path {path!r} violates task allowed/forbidden path scope."
            )
    return errors


def run_preflight(
    task: BridgeTask,
    worktree_path: Path,
    *,
    expected_branch: str | None = None,
    expected_head: str | None = None,
    changed_files: Sequence[str] | None = None,
) -> PreflightResult:
    """Verify git worktree cleanliness, branch/HEAD preconditions, and path scope."""
    errors: list[str] = []
    warnings: list[str] = []

    try:
        status = inspect_worktree(worktree_path)
    except PreflightError as exc:
        return PreflightResult(ok=False, worktree=None, errors=(str(exc),))

    if not status.branch:
        errors.append("Worktree is in detached HEAD state; refusing execution.")

    branch_to_match = expected_branch if expected_branch is not None else task.target_branch
    if branch_to_match and status.branch and status.branch != branch_to_match:
        errors.append(
            f"Worktree branch mismatch: on {status.branch!r}, expected {branch_to_match!r}."
        )

    if expected_head and status.head_sha != expected_head.strip():
        errors.append(
            f"Worktree HEAD mismatch: at {status.head_sha[:12]!r}, "
            f"expected {expected_head.strip()[:12]!r}."
        )

    if not status.is_clean:
        sample = "; ".join(redact_text(entry) for entry in status.dirty_entries[:5])
        errors.append(
            "Worktree is dirty; refusing execution without stashing or cleaning "
            f"({len(status.dirty_entries)} entries: {sample})."
        )

    if changed_files:
        errors.extend(
            validate_changed_paths(
                changed_files, task.allowed_paths, task.forbidden_paths
            )
        )

    return PreflightResult(
        ok=len(errors) == 0,
        worktree=status,
        errors=tuple(errors),
        warnings=tuple(warnings),
    )
