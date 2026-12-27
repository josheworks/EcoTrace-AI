"""ADOMO Agent Bridge Free v1 local worker and CLI entrypoint."""

from __future__ import annotations

import argparse
from dataclasses import replace
import getpass
import json
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Sequence

from tools.agent_bridge.executors import (
    AgyCliExecutor,
    AgyMode,
    DisabledReviewerAdapter,
    NoopExecutor,
    ReviewerAdapter,
    TaskExecutor,
)
from tools.agent_bridge.github_client import GitHubIssuesClient
from tools.agent_bridge.models import (
    STATE_BLOCKED,
    STATE_READY,
    STATE_REVIEW,
    STATE_RUNNING,
    BridgeError,
    BridgeTask,
    ExecutionResult,
    GitHubIssue,
    PreflightResult,
    ScopeCheckResult,
    StateRecord,
    WorkerReport,
    validate_transition,
)
from tools.agent_bridge.parser import validate_task_issue
from tools.agent_bridge.preflight import run_preflight, verify_post_execution_scope
from tools.agent_bridge.redaction import redact_text, redact_value


def default_worker_id() -> str:
    """Return a non-secret local worker identifier."""
    return f"{getpass.getuser()}@{socket.gethostname()}"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


class StateMachineTracker:
    """In-memory tracker enforcing valid ADOMO Agent Bridge label transitions."""

    def __init__(self, *, issue_number: int, initial_state: str, worker_id: str) -> None:
        self.issue_number = issue_number
        self.current_state = initial_state
        self.worker_id = worker_id
        self.history: list[StateRecord] = []

    def transition(self, next_state: str, *, reason: str) -> StateRecord:
        """Transition from current_state to next_state or raise InvalidStateTransitionError."""
        validate_transition(self.current_state, next_state)
        record = StateRecord(
            issue_number=self.issue_number,
            worker_id=self.worker_id,
            timestamp_utc=_utc_now(),
            from_state=self.current_state,
            to_state=next_state,
            reason=redact_text(reason),
        )
        self.current_state = next_state
        self.history.append(record)
        return record


class AgentBridgeWorker:
    """Coordinates discovery, validation, preflight, execution, and reporting."""

    def __init__(
        self,
        *,
        github_client: GitHubIssuesClient | None = None,
        executor: TaskExecutor | None = None,
        reviewer: ReviewerAdapter | None = None,
        worker_id: str | None = None,
    ) -> None:
        self._github = github_client or GitHubIssuesClient()
        self._executor = executor or NoopExecutor()
        self._reviewer = reviewer or DisabledReviewerAdapter()
        self._worker_id = worker_id or default_worker_id()

    def discover_tasks(
        self,
        repo: str,
        *,
        expected_branch: str | None = None,
    ) -> list[tuple[GitHubIssue, BridgeTask | None, str | None]]:
        """Fetch open `agent-bridge` + `agent-ready` issues and validate each body."""
        issues = self._github.list_bridge_issues(repo)
        discovered: list[tuple[GitHubIssue, BridgeTask | None, str | None]] = []
        for issue in issues:
            try:
                task = validate_task_issue(
                    issue,
                    expected_repo=repo,
                    expected_branch=expected_branch,
                    require_ready_label=True,
                )
                discovered.append((issue, task, None))
            except BridgeError as exc:
                discovered.append((issue, None, redact_text(str(exc))))
        return discovered

    def process_issue(
        self,
        repo: str,
        issue_number: int,
        worktree_path: Path,
        *,
        expected_branch: str | None = None,
        expected_head: str | None = None,
        changed_files: Sequence[str] | None = None,
        dry_run: bool = True,
        execute: bool = False,
        allow_high_risk: bool = False,
    ) -> WorkerReport:
        """Discover, validate, preflight, and execute (if opted-in) a single issue."""
        effective_dry_run = dry_run or not execute
        timestamp = _utc_now()
        errors: list[str] = []
        preflight: PreflightResult | None = None
        post_check: ScopeCheckResult | None = None
        tracker: StateMachineTracker | None = None

        try:
            issue = self._github.get_issue(repo, issue_number)
            task = validate_task_issue(
                issue,
                expected_repo=repo,
                expected_branch=expected_branch,
                require_ready_label=True,
            )
        except BridgeError as exc:
            return WorkerReport(
                issue_number=issue_number,
                repository=repo,
                target_branch=expected_branch or "",
                dry_run=effective_dry_run,
                final_state=STATE_BLOCKED,
                worker_id=self._worker_id,
                timestamp_utc=timestamp,
                preflight=None,
                execution=None,
                errors=(redact_text(str(exc)),),
            )

        tracker = StateMachineTracker(
            issue_number=task.issue_number,
            initial_state=task.state_label or STATE_READY,
            worker_id=self._worker_id,
        )

        preflight = run_preflight(
            task,
            worktree_path,
            expected_branch=expected_branch,
            expected_head=expected_head,
            changed_files=changed_files,
        )
        if not preflight.ok or preflight.worktree is None:
            tracker.transition(
                STATE_BLOCKED,
                reason="Preflight safety check failed: " + "; ".join(preflight.errors),
            )
            return WorkerReport(
                issue_number=task.issue_number,
                repository=task.repository,
                target_branch=task.target_branch,
                dry_run=effective_dry_run,
                final_state=tracker.current_state,
                worker_id=self._worker_id,
                timestamp_utc=timestamp,
                preflight=preflight,
                execution=None,
                transitions=tuple(tracker.history),
                errors=tuple(redact_text(err) for err in preflight.errors),
            )

        if (
            not effective_dry_run
            and task.risk_level == "high"
            and self._executor.name != "noop"
            and not allow_high_risk
        ):
            msg = (
                "Execution refused: high-risk task requires explicit "
                "allow_high_risk=True (--allow-high-risk) opt-in."
            )
            tracker.transition(STATE_BLOCKED, reason=msg)
            return WorkerReport(
                issue_number=task.issue_number,
                repository=task.repository,
                target_branch=task.target_branch,
                dry_run=effective_dry_run,
                final_state=tracker.current_state,
                worker_id=self._worker_id,
                timestamp_utc=timestamp,
                preflight=preflight,
                execution=None,
                transitions=tuple(tracker.history),
                errors=(msg,),
            )

        tracker.transition(
            STATE_RUNNING,
            reason=(
                "Dry-run claim simulation"
                if effective_dry_run
                else "Worker claimed task for execution"
            ),
        )

        try:
            execution = self._executor.execute(
                task, worktree_path, dry_run=effective_dry_run
            )
        except Exception as exc:
            redacted_exc = redact_text(str(exc))
            execution = ExecutionResult(
                executor_name=getattr(self._executor, "name", "unknown"),
                status="failed",
                dry_run=effective_dry_run,
                summary=f"Executor raised {type(exc).__name__}: {redacted_exc}",
                known_gaps=("Execution aborted due to unhandled executor exception.",),
            )

        baseline_wt = preflight.worktree
        post_check = verify_post_execution_scope(
            task,
            worktree_path,
            baseline_branch=baseline_wt.branch,
            baseline_head=baseline_wt.head_sha,
            reported_changed_files=execution.changed_files,
        )

        if effective_dry_run and post_check.changed_files:
            post_check = ScopeCheckResult(
                ok=False,
                changed_files=post_check.changed_files,
                violations=(
                    *post_check.violations,
                    "Dry-run invariant violated: worktree was modified during dry-run.",
                ),
                head_sha=post_check.head_sha,
                branch=post_check.branch,
            )

        real_commit_sha = (
            post_check.head_sha
            if (post_check.head_sha and post_check.head_sha != baseline_wt.head_sha)
            else execution.commit_sha
        )
        execution = replace(
            execution,
            summary=redact_text(execution.summary),
            handoff_instruction=redact_text(execution.handoff_instruction),
            changed_files=post_check.changed_files or execution.changed_files,
            commit_sha=real_commit_sha,
            known_gaps=tuple(redact_text(g) for g in execution.known_gaps),
        )

        if execution.status not in ("dry_run", "handoff", "executed"):
            errors.append(redact_text(execution.summary))
        if not post_check.ok:
            errors.extend(redact_text(v) for v in post_check.violations)

        if errors:
            tracker.transition(STATE_BLOCKED, reason="; ".join(errors))
        else:
            tracker.transition(STATE_REVIEW, reason=execution.summary)

        known_gaps = list(execution.known_gaps)
        provisional_report = WorkerReport(
            issue_number=task.issue_number,
            repository=task.repository,
            target_branch=task.target_branch,
            dry_run=effective_dry_run,
            final_state=tracker.current_state,
            worker_id=self._worker_id,
            timestamp_utc=timestamp,
            preflight=preflight,
            execution=execution,
            transitions=tuple(tracker.history),
            errors=tuple(errors),
            post_check=post_check,
        )
        try:
            reviewer_decision = self._reviewer.review(provisional_report)
            reviewer_status = reviewer_decision.status
            if reviewer_decision.status == "disabled":
                known_gaps.append(redact_text(reviewer_decision.summary))
        except Exception as exc:
            reviewer_status = "blocked"
            known_gaps.append(
                f"Reviewer adapter raised {type(exc).__name__}: {redact_text(str(exc))}"
            )

        return WorkerReport(
            issue_number=task.issue_number,
            repository=task.repository,
            target_branch=task.target_branch,
            dry_run=effective_dry_run,
            final_state=tracker.current_state,
            worker_id=self._worker_id,
            timestamp_utc=timestamp,
            preflight=preflight,
            execution=execution,
            transitions=tuple(tracker.history),
            errors=tuple(errors),
            reviewer_status=reviewer_status,
            known_gaps=tuple(dict.fromkeys(redact_text(g) for g in known_gaps)),
            post_check=post_check,
        )


def _report_to_dict(report: WorkerReport) -> dict[str, object]:
    payload = {
        "issue_number": report.issue_number,
        "repository": report.repository,
        "target_branch": report.target_branch,
        "dry_run": report.dry_run,
        "final_state": report.final_state,
        "worker_id": report.worker_id,
        "timestamp_utc": report.timestamp_utc,
        "reviewer_status": report.reviewer_status,
        "errors": list(report.errors),
        "known_gaps": list(report.known_gaps),
        "transitions": [
            {
                "from_state": t.from_state,
                "to_state": t.to_state,
                "timestamp_utc": t.timestamp_utc,
                "reason": t.reason,
            }
            for t in report.transitions
        ],
        "preflight": (
            {
                "ok": report.preflight.ok,
                "errors": list(report.preflight.errors),
                "branch": report.preflight.worktree.branch if report.preflight.worktree else None,
                "head_sha": report.preflight.worktree.head_sha if report.preflight.worktree else None,
                "is_clean": report.preflight.worktree.is_clean if report.preflight.worktree else None,
            }
            if report.preflight is not None
            else None
        ),
        "post_check": (
            {
                "ok": report.post_check.ok,
                "changed_files": list(report.post_check.changed_files),
                "violations": list(report.post_check.violations),
                "branch": report.post_check.branch,
                "head_sha": report.post_check.head_sha,
            }
            if report.post_check is not None
            else None
        ),
        "execution": (
            {
                "executor_name": report.execution.executor_name,
                "status": report.execution.status,
                "dry_run": report.execution.dry_run,
                "summary": report.execution.summary,
                "handoff_instruction": report.execution.handoff_instruction,
                "commit_sha": report.execution.commit_sha,
                "changed_files": list(report.execution.changed_files),
            }
            if report.execution is not None
            else None
        ),
    }
    return redact_value(payload)  # type: ignore[return-value]


def build_arg_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser with dry-run enabled by default."""
    parser = argparse.ArgumentParser(
        prog="python -m tools.agent_bridge",
        description="ADOMO Agent Bridge Free v1 local worker (dry-run by default).",
    )
    parser.add_argument(
        "--repo",
        default="josheworks/EcoTrace-AI",
        help="GitHub repository in 'owner/repo' format (default: josheworks/EcoTrace-AI).",
    )
    parser.add_argument(
        "--issue",
        type=int,
        default=None,
        help="Specific GitHub issue number to inspect/process. Omit to discover ready issues.",
    )
    parser.add_argument(
        "--worktree",
        type=Path,
        default=Path("."),
        help="Dedicated local Git worktree path for preflight and execution.",
    )
    parser.add_argument(
        "--branch",
        default=None,
        help="Expected local Git branch (defaults to issue target branch).",
    )
    parser.add_argument(
        "--head",
        default=None,
        help="Expected HEAD commit SHA for strict precondition verification.",
    )
    parser.add_argument(
        "--execute",
        action="store_true",
        default=False,
        help="Explicitly opt out of dry-run mode (still refuses dirty worktrees).",
    )
    parser.add_argument(
        "--allow-high-risk",
        action="store_true",
        default=False,
        help="Allow non-noop execution for tasks labeled risk_level=high.",
    )
    parser.add_argument(
        "--executor",
        choices=("noop", "agy"),
        default="noop",
        help="Task executor adapter (default: noop).",
    )
    parser.add_argument(
        "--agy-mode",
        choices=("plan", "accept-edits", "auto"),
        default="plan",
        help="Verified `agy --mode` setting when --executor agy is selected (default: plan).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        default=False,
        help="Emit redacted JSON output instead of Markdown.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint for ADOMO Agent Bridge Free v1."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    dry_run = not args.execute
    if args.executor == "agy":
        mode: AgyMode = args.agy_mode
        executor: TaskExecutor = AgyCliExecutor(
            mode=mode,
            sandbox=True,
            allow_execute=args.execute,
        )
    else:
        executor = NoopExecutor()

    worker = AgentBridgeWorker(executor=executor)

    if args.issue is None:
        try:
            discovered = worker.discover_tasks(args.repo, expected_branch=args.branch)
        except BridgeError as exc:
            print(redact_text(f"Error discovering issues: {exc}"))
            return 1

        if args.json:
            output = [
                {
                    "number": issue.number,
                    "title": issue.title,
                    "valid": task is not None,
                    "target_branch": task.target_branch if task else None,
                    "risk_level": task.risk_level if task else None,
                    "validation_error": err,
                }
                for issue, task, err in discovered
            ]
            print(json.dumps(redact_value(output), indent=2))
        else:
            if not discovered:
                print(f"No open `agent-bridge` + `agent-ready` issues found in {args.repo}.")
            for issue, task, err in discovered:
                status = "VALID" if task is not None else f"INVALID ({err})"
                print(f"#{issue.number} {issue.title} -> {status}")
        return 0

    report = worker.process_issue(
        args.repo,
        args.issue,
        args.worktree,
        expected_branch=args.branch,
        expected_head=args.head,
        dry_run=dry_run,
        execute=args.execute,
        allow_high_risk=args.allow_high_risk,
    )
    if args.json:
        print(json.dumps(_report_to_dict(report), indent=2))
    else:
        print(report.to_markdown())

    return (
        0
        if not report.errors
        and (report.preflight is None or report.preflight.ok)
        and (report.post_check is None or report.post_check.ok)
        else 1
    )
