"""Data models, label constants, and state machine rules for ADOMO Agent Bridge."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Literal

from tools.agent_bridge.redaction import redact_text

BRIDGE_LABEL = "agent-bridge"

STATE_READY = "agent-ready"
STATE_RUNNING = "agent-running"
STATE_REVIEW = "agent-review"
STATE_BLOCKED = "agent-blocked"
STATE_DONE = "agent-done"

STATE_LABELS: tuple[str, ...] = (
    STATE_READY,
    STATE_RUNNING,
    STATE_REVIEW,
    STATE_BLOCKED,
    STATE_DONE,
)

# Explicit label transitions enforced by the local worker state tracker.
VALID_TRANSITIONS: dict[str, frozenset[str]] = {
    STATE_READY: frozenset({STATE_RUNNING, STATE_BLOCKED}),
    STATE_RUNNING: frozenset({STATE_REVIEW, STATE_BLOCKED}),
    STATE_REVIEW: frozenset({STATE_DONE, STATE_RUNNING, STATE_BLOCKED}),
    STATE_BLOCKED: frozenset({STATE_READY, STATE_RUNNING}),
    STATE_DONE: frozenset(),
}

RiskLevel = Literal["low", "medium", "high"]
VALID_RISK_LEVELS: frozenset[str] = frozenset({"low", "medium", "high"})


class BridgeError(Exception):
    """Base exception for all ADOMO Agent Bridge errors."""


class TaskValidationError(BridgeError):
    """Raised when an issue does not satisfy bridge label or schema rules."""


class InvalidStateTransitionError(BridgeError):
    """Raised when an invalid label state transition is attempted."""


class PreflightError(BridgeError):
    """Raised when git worktree or path-scope preconditions fail."""


class GitHubAPIError(BridgeError):
    """Raised when GitHub API discovery fails or hits rate limits."""


class ExecutorError(BridgeError):
    """Raised when a task executor fails fatally or is invoked unsafely."""


def extract_bridge_state(labels: Iterable[str]) -> str:
    """Return the single active bridge state label, or raise TaskValidationError."""
    normalized = {label.strip().lower() for label in labels if label and label.strip()}
    active_states = sorted(s for s in STATE_LABELS if s in normalized)
    if not active_states:
        raise TaskValidationError(
            "Issue must contain one bridge state label from: "
            + ", ".join(STATE_LABELS)
        )
    if len(active_states) > 1:
        raise TaskValidationError(
            "Issue has ambiguous multiple bridge state labels: "
            + ", ".join(active_states)
        )
    return active_states[0]


def validate_transition(current_state: str, next_state: str) -> None:
    """Validate a label state transition against VALID_TRANSITIONS."""
    if current_state not in VALID_TRANSITIONS:
        raise InvalidStateTransitionError(f"Unknown current state: {current_state!r}")
    if next_state not in VALID_TRANSITIONS:
        raise InvalidStateTransitionError(f"Unknown target state: {next_state!r}")
    allowed = VALID_TRANSITIONS[current_state]
    if next_state not in allowed:
        raise InvalidStateTransitionError(
            f"Illegal bridge transition {current_state!r} -> {next_state!r}; "
            f"allowed targets: {sorted(allowed)}"
        )


@dataclass(frozen=True)
class GitHubIssue:
    """Minimal read-only representation of a GitHub issue."""

    number: int
    title: str
    body: str
    state: str
    labels: tuple[str, ...]
    html_url: str
    updated_at: str = ""
    author: str = ""


@dataclass(frozen=True)
class BridgeTask:
    """Validated task contract parsed from a GitHub issue."""

    issue_number: int
    title: str
    html_url: str
    state_label: str
    goal: str
    non_goals: str
    repository: str
    target_branch: str
    allowed_paths: tuple[str, ...]
    forbidden_paths: tuple[str, ...]
    acceptance_criteria: tuple[str, ...]
    required_test_commands: tuple[str, ...]
    risk_level: RiskLevel
    approval_requirement: str
    worker_report_format: str


@dataclass(frozen=True)
class WorktreeStatus:
    """Observed Git state of a local worktree."""

    worktree_path: str
    repo_root: str
    branch: str
    head_sha: str
    is_clean: bool
    dirty_entries: tuple[str, ...] = ()


@dataclass(frozen=True)
class PreflightResult:
    """Outcome of pre-execution worktree and scope safety checks."""

    ok: bool
    worktree: WorktreeStatus | None
    errors: tuple[str, ...] = ()
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class ScopeCheckResult:
    """Outcome of post-execution Git diff and path-scope verification."""

    ok: bool
    changed_files: tuple[str, ...] = ()
    violations: tuple[str, ...] = ()
    head_sha: str = ""
    branch: str = ""


@dataclass(frozen=True)
class CommandResult:
    """Result of a command planned or executed during task handling."""

    command: str
    exit_code: int | None
    executed: bool
    output_excerpt: str = ""


@dataclass(frozen=True)
class ExecutionResult:
    """Result returned by a TaskExecutor implementation."""

    executor_name: str
    status: Literal["dry_run", "handoff", "executed", "failed"]
    dry_run: bool
    summary: str
    handoff_instruction: str = ""
    commands: tuple[CommandResult, ...] = ()
    changed_files: tuple[str, ...] = ()
    commit_sha: str = ""
    known_gaps: tuple[str, ...] = ()


@dataclass(frozen=True)
class StateRecord:
    """Auditable record of a local bridge state transition."""

    issue_number: int
    worker_id: str
    timestamp_utc: str
    from_state: str
    to_state: str
    reason: str


@dataclass(frozen=True)
class WorkerReport:
    """Structured final report emitted by AgentBridgeWorker."""

    issue_number: int
    repository: str
    target_branch: str
    dry_run: bool
    final_state: str
    worker_id: str
    timestamp_utc: str
    preflight: PreflightResult | None
    execution: ExecutionResult | None
    transitions: tuple[StateRecord, ...] = ()
    errors: tuple[str, ...] = ()
    reviewer_status: str = "manual_chatgpt_session_required"
    known_gaps: tuple[str, ...] = field(default_factory=tuple)
    post_check: ScopeCheckResult | None = None

    def to_markdown(self) -> str:
        """Render a concise Markdown worker report safe for GitHub comments."""
        lines = [
            f"### ADOMO Agent Bridge Report — Issue #{self.issue_number}",
            f"- Repository: `{self.repository}`",
            f"- Target branch: `{self.target_branch}`",
            f"- Worker ID: `{self.worker_id}`",
            f"- Timestamp (UTC): `{self.timestamp_utc}`",
            f"- Mode: `{'dry-run' if self.dry_run else 'execute'}`",
            f"- Final state: `{self.final_state}`",
            f"- Reviewer boundary: `{self.reviewer_status}`",
        ]
        if self.preflight is not None:
            wt = self.preflight.worktree
            lines.append(
                f"- Preflight: `{'PASS' if self.preflight.ok else 'FAIL'}`"
                + (
                    f" (branch=`{wt.branch}`, head=`{wt.head_sha[:12]}`, clean={wt.is_clean})"
                    if wt is not None
                    else ""
                )
            )
            for err in self.preflight.errors:
                lines.append(f"  - Preflight error: {err}")
        if self.post_check is not None:
            lines.append(
                f"- Post-execution scope check: `{'PASS' if self.post_check.ok else 'FAIL'}`"
                + (
                    f" (branch=`{self.post_check.branch}`, head=`{self.post_check.head_sha[:12]}`)"
                    if self.post_check.head_sha
                    else ""
                )
            )
            for violation in self.post_check.violations:
                lines.append(f"  - Scope violation: {violation}")
        if self.execution is not None:
            lines.append(
                f"- Executor: `{self.execution.executor_name}` (`{self.execution.status}`)"
            )
            lines.append(f"- Summary: {self.execution.summary}")
            if self.execution.commit_sha:
                lines.append(f"- Commit SHA: `{self.execution.commit_sha}`")
            if self.execution.changed_files:
                lines.append("- Changed files:")
                for path in self.execution.changed_files:
                    lines.append(f"  - `{path}`")
            if self.execution.commands:
                lines.append("- Commands:")
                for cmd in self.execution.commands:
                    lines.append(
                        f"  - `{cmd.command}` (executed={cmd.executed}, exit_code={cmd.exit_code})"
                    )
            if self.execution.handoff_instruction:
                lines.append("")
                lines.append("#### Handoff Instruction")
                lines.append("```text")
                lines.append(self.execution.handoff_instruction)
                lines.append("```")
        if self.errors:
            lines.append("- Errors:")
            for err in self.errors:
                lines.append(f"  - {err}")
        gaps = list(self.known_gaps)
        if self.execution and self.execution.known_gaps:
            gaps.extend(self.execution.known_gaps)
        if gaps:
            lines.append("- Known gaps:")
            for gap in gaps:
                lines.append(f"  - {gap}")
        return redact_text("\n".join(lines))
