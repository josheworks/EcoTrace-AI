"""Git worktree safety preflight and post-execution path-scope enforcement."""

from __future__ import annotations

import fnmatch
import subprocess
from pathlib import Path, PurePosixPath
from typing import Sequence

from tools.agent_bridge.models import (
    BridgeTask,
    PreflightError,
    PreflightResult,
    ScopeCheckResult,
    WorktreeStatus,
)
from tools.agent_bridge.redaction import redact_text

ALWAYS_FORBIDDEN_PATTERNS: tuple[str, ...] = (".git/**", ".git")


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
        if fnmatch.fnmatchcase(rel_path, norm_pattern):
            return True
        if norm_pattern.startswith("**/"):
            return fnmatch.fnmatchcase(rel_path, norm_pattern[3:])
        return False

    return rel_path == norm_pattern or rel_path.startswith(f"{norm_pattern}/")


def is_path_allowed(
    rel_path: str,
    allowed_paths: Sequence[str],
    forbidden_paths: Sequence[str],
) -> bool:
    """Return True only if rel_path matches allowed_paths and no forbidden_paths."""
    normalized = _normalize_rel_path(rel_path)
    effective_forbidden = (*ALWAYS_FORBIDDEN_PATTERNS, *forbidden_paths)
    if any(_matches_scope_pattern(normalized, pat) for pat in effective_forbidden):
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
            errors.append(redact_text(str(exc)))
            continue
        if not allowed:
            errors.append(
                f"Changed path {redact_text(path)!r} violates task allowed/forbidden path scope."
            )
    return errors


def _parse_porcelain_z_paths(raw: str) -> list[str]:
    """Extract all touched paths (including rename/copy sources) from `git status -z`."""
    if not raw:
        return []
    tokens = raw.split("\0")
    paths: list[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4:
            continue
        status_xy = entry[:2]
        path = entry[3:]
        if path:
            paths.append(path)
        if "R" in status_xy or "C" in status_xy:
            if idx < len(tokens) and tokens[idx]:
                paths.append(tokens[idx])
            idx += 1
    return paths


def _parse_nul_lines(raw: str) -> list[str]:
    return [item for item in raw.split("\0") if item]


def collect_worktree_changed_paths(
    worktree_path: Path,
    *,
    baseline_head: str | None = None,
) -> tuple[str, ...]:
    """Collect modified, staged, renamed, untracked, and newly committed paths."""
    resolved = worktree_path.resolve()
    touched: set[str] = set()

    porcelain_z = _run_git(
        resolved, "-c", "core.quotepath=false", "status", "--porcelain=v1", "-uall", "-z"
    )
    for path in _parse_porcelain_z_paths(porcelain_z):
        touched.add(_normalize_rel_path(path))

    # Include diff against HEAD (unstaged & staged) cleanly without renames hiding paths
    diff_head = _run_git(
        resolved,
        "-c",
        "core.quotepath=false",
        "diff",
        "--name-only",
        "--no-renames",
        "-z",
        "HEAD",
    )
    for path in _parse_nul_lines(diff_head):
        touched.add(_normalize_rel_path(path))

    if baseline_head:
        current_head = _run_git(resolved, "rev-parse", "HEAD").strip()
        if current_head != baseline_head.strip():
            commit_diff = _run_git(
                resolved,
                "-c",
                "core.quotepath=false",
                "diff",
                "--name-only",
                "--no-renames",
                "-z",
                f"{baseline_head.strip()}..HEAD",
            )
            for path in _parse_nul_lines(commit_diff):
                touched.add(_normalize_rel_path(path))

    return tuple(sorted(touched))


def _check_symlink_target_scope(
    worktree_path: Path,
    rel_path: str,
    allowed_paths: Sequence[str],
    forbidden_paths: Sequence[str],
) -> str | None:
    """Reject symlinks that escape the worktree root or resolve to disallowed paths."""
    root_resolved = worktree_path.resolve()
    candidate = worktree_path / rel_path
    if not candidate.is_symlink():
        return None
    try:
        target_resolved = candidate.resolve(strict=False)
        target_rel = target_resolved.relative_to(root_resolved).as_posix()
    except ValueError:
        return f"Symlink {rel_path!r} points outside worktree root."

    if not target_rel or target_rel == ".":
        return f"Symlink {rel_path!r} resolves to worktree root."
    if not is_path_allowed(target_rel, allowed_paths, forbidden_paths):
        return (
            f"Symlink {rel_path!r} points to disallowed/forbidden path {target_rel!r}."
        )
    return None


def verify_post_execution_scope(
    task: BridgeTask,
    worktree_path: Path,
    *,
    baseline_branch: str,
    baseline_head: str,
    reported_changed_files: Sequence[str] = (),
) -> ScopeCheckResult:
    """Verify actual Git diff, branch state, and symlinks against task scope."""
    violations: list[str] = []
    try:
        status = inspect_worktree(worktree_path)
    except PreflightError as exc:
        return ScopeCheckResult(
            ok=False,
            changed_files=tuple(reported_changed_files),
            violations=(redact_text(str(exc)),),
        )

    if not status.branch:
        violations.append("Worktree entered detached HEAD state during execution.")
    elif baseline_branch and status.branch != baseline_branch:
        violations.append(
            f"Worktree branch changed unexpectedly during execution: "
            f"{baseline_branch!r} -> {status.branch!r}."
        )

    try:
        git_changed = collect_worktree_changed_paths(
            worktree_path, baseline_head=baseline_head
        )
    except PreflightError as exc:
        return ScopeCheckResult(
            ok=False,
            changed_files=tuple(reported_changed_files),
            violations=(*violations, redact_text(str(exc))),
            head_sha=status.head_sha,
            branch=status.branch,
        )

    combined_set: set[str] = set(git_changed)
    for reported in reported_changed_files:
        try:
            combined_set.add(_normalize_rel_path(reported))
        except PreflightError as exc:
            violations.append(redact_text(str(exc)))

    all_changed = tuple(sorted(combined_set))
    violations.extend(
        validate_changed_paths(all_changed, task.allowed_paths, task.forbidden_paths)
    )

    for rel_path in all_changed:
        symlink_err = _check_symlink_target_scope(
            worktree_path, rel_path, task.allowed_paths, task.forbidden_paths
        )
        if symlink_err:
            violations.append(symlink_err)

    return ScopeCheckResult(
        ok=len(violations) == 0,
        changed_files=all_changed,
        violations=tuple(violations),
        head_sha=status.head_sha,
        branch=status.branch,
    )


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
        return PreflightResult(ok=False, worktree=None, errors=(redact_text(str(exc)),))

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
