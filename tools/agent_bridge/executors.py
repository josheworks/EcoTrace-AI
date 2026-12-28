"""Executor and future reviewer adapter interfaces for ADOMO Agent Bridge."""

from __future__ import annotations

import shutil
import subprocess
from abc import ABC, abstractmethod
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Literal

from tools.agent_bridge.models import (
    BridgeTask,
    CommandResult,
    ExecutionResult,
    ExecutorError,
    WorkerReport,
)
from tools.agent_bridge.redaction import redact_text

AgyMode = Literal["plan", "accept-edits", "auto"]
VALID_AGY_MODES: frozenset[str] = frozenset({"plan", "accept-edits", "auto"})


def build_task_handoff_prompt(task: BridgeTask, worktree_path: Path) -> str:
    """Build a bounded, redacted prompt summarizing the approved task scope."""
    allowed = "\n".join(f"- {p}" for p in task.allowed_paths)
    forbidden = "\n".join(f"- {p}" for p in task.forbidden_paths)
    criteria = "\n".join(f"- {c}" for c in task.acceptance_criteria)
    tests = "\n".join(f"- {t}" for t in task.required_test_commands)
    prompt = (
        f"Execute ADOMO Agent Bridge task #{task.issue_number}: {task.title}\n"
        f"Repository: {task.repository}\n"
        f"Target branch: {task.target_branch}\n"
        f"Worktree: {worktree_path}\n"
        f"Risk level: {task.risk_level}\n\n"
        f"Goal:\n{task.goal}\n\n"
        f"Non-goals:\n{task.non_goals}\n\n"
        f"Allowed paths:\n{allowed}\n\n"
        f"Forbidden paths:\n{forbidden}\n\n"
        f"Acceptance criteria:\n{criteria}\n\n"
        f"Required test commands:\n{tests}\n"
    )
    return redact_text(prompt)


class TaskExecutor(ABC):
    """Abstract executor interface behind which Antigravity automation sits."""

    name: str

    @abstractmethod
    def execute(
        self,
        task: BridgeTask,
        worktree_path: Path,
        *,
        dry_run: bool = True,
    ) -> ExecutionResult:
        """Execute or prepare a validated BridgeTask inside worktree_path."""


class NoopExecutor(TaskExecutor):
    """Safe default executor that never modifies files or launches a model runtime."""

    name = "noop"

    def execute(
        self,
        task: BridgeTask,
        worktree_path: Path,
        *,
        dry_run: bool = True,
    ) -> ExecutionResult:
        prompt = build_task_handoff_prompt(task, worktree_path)
        planned_commands = tuple(
            CommandResult(command=cmd, exit_code=None, executed=False)
            for cmd in task.required_test_commands
        )
        handoff = (
            f"Manual / safe handoff for issue #{task.issue_number} ({task.repository} "
            f"@ {task.target_branch}):\n"
            f"Worktree: {worktree_path}\n"
            f"Required tests (not executed in noop mode):\n"
            + "\n".join(f"  - {cmd}" for cmd in task.required_test_commands)
            + "\n\nTask prompt:\n"
            + prompt
        )
        return ExecutionResult(
            executor_name=self.name,
            status="dry_run" if dry_run else "handoff",
            dry_run=dry_run,
            summary=(
                "Dry-run validation succeeded; no external executor invoked."
                if dry_run
                else "No-op handoff prepared; no automated code edits performed."
            ),
            handoff_instruction=redact_text(handoff),
            commands=planned_commands,
            known_gaps=(
                "NoopExecutor does not edit code or invoke Antigravity CLI.",
            ),
        )


SubprocessRunner = Callable[..., subprocess.CompletedProcess[str]]


class AgyCliExecutor(TaskExecutor):
    """Opt-in executor wrapping verified Antigravity CLI (`agy` 1.6.4) print flags."""

    name = "agy-cli"

    def __init__(
        self,
        *,
        binary_path: str | None = None,
        mode: AgyMode = "plan",
        sandbox: bool = True,
        print_timeout_seconds: int = 300,
        allow_execute: bool = False,
        runner: SubprocessRunner | None = None,
    ) -> None:
        if mode not in VALID_AGY_MODES:
            raise ExecutorError(
                f"Invalid agy --mode {mode!r}; expected one of {sorted(VALID_AGY_MODES)}."
            )
        if mode != "plan" and not sandbox:
            raise ExecutorError(
                "Non-plan agy execution modes require --sandbox to remain enabled."
            )
        if print_timeout_seconds < 0:
            raise ExecutorError("print_timeout_seconds must be non-negative.")
        self._binary_path = binary_path
        self._mode = mode
        self._sandbox = sandbox
        self._print_timeout_seconds = print_timeout_seconds
        self._allow_execute = allow_execute
        self._runner = runner or subprocess.run

    def resolve_binary(self) -> str | None:
        """Locate the verified `agy` executable if installed."""
        if self._binary_path:
            candidate = Path(self._binary_path)
            return str(candidate) if candidate.exists() else None
        return shutil.which("agy")

    def build_command(self, agy_bin: str, task: BridgeTask, worktree_path: Path) -> list[str]:
        """Construct the command using only verified `agy --help` flags."""
        prompt = build_task_handoff_prompt(task, worktree_path)
        cmd = [
            agy_bin,
            "--print",
            "--output-format",
            "json",
            "--mode",
            self._mode,
            "--disable-slash-commands",
            "--print-timeout",
            f"{self._print_timeout_seconds}s",
            "--add-dir",
            str(worktree_path),
        ]
        if self._sandbox:
            cmd.append("--sandbox")
        cmd.append(prompt)
        return cmd

    def execute(
        self,
        task: BridgeTask,
        worktree_path: Path,
        *,
        dry_run: bool = True,
    ) -> ExecutionResult:
        agy_bin = self.resolve_binary() or "agy"
        cmd = self.build_command(agy_bin, task, worktree_path)
        display_cmd = " ".join(cmd[:-1]) + " <task-prompt>"

        if dry_run:
            return ExecutionResult(
                executor_name=self.name,
                status="dry_run",
                dry_run=True,
                summary=(
                    "Dry-run guard active: prepared verified `agy --print` command "
                    "without executing."
                ),
                handoff_instruction=display_cmd,
                commands=(
                    CommandResult(command=display_cmd, exit_code=None, executed=False),
                ),
                known_gaps=(
                    "Requires explicit `--execute --executor agy` and an active `agy login` session.",
                ),
            )

        if not self._allow_execute:
            return ExecutionResult(
                executor_name=self.name,
                status="failed",
                dry_run=False,
                summary="Execution refused: AgyCliExecutor requires explicit allow_execute=True opt-in.",
                handoff_instruction=display_cmd,
                commands=(
                    CommandResult(command=display_cmd, exit_code=None, executed=False),
                ),
                known_gaps=("Missing explicit allow_execute=True opt-in.",),
            )

        resolved_bin = self.resolve_binary()
        if not resolved_bin:
            return ExecutionResult(
                executor_name=self.name,
                status="failed",
                dry_run=False,
                summary="Execution failed: installed `agy` CLI was not found in PATH.",
                handoff_instruction=build_task_handoff_prompt(task, worktree_path),
                known_gaps=("`agy` binary not found in PATH.",),
            )

        try:
            proc = self._runner(
                cmd,
                cwd=str(worktree_path),
                capture_output=True,
                text=True,
                check=False,
                timeout=max(self._print_timeout_seconds, 1) + 15,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            return ExecutionResult(
                executor_name=self.name,
                status="failed",
                dry_run=False,
                summary=f"Failed to invoke `agy` CLI: {redact_text(str(exc))}",
                commands=(
                    CommandResult(command=display_cmd, exit_code=1, executed=True),
                ),
                known_gaps=("`agy` subprocess invocation raised an error.",),
            )

        excerpt = redact_text(((proc.stdout or "") + "\n" + (proc.stderr or "")).strip())[:1000]
        succeeded = proc.returncode == 0
        return ExecutionResult(
            executor_name=self.name,
            status="executed" if succeeded else "failed",
            dry_run=False,
            summary=(
                "Executed `agy --print` task turn."
                if succeeded
                else f"`agy --print` exited with status {proc.returncode}."
            ),
            commands=(
                CommandResult(
                    command=display_cmd,
                    exit_code=proc.returncode,
                    executed=True,
                    output_excerpt=excerpt,
                ),
            ),
            known_gaps=(
                ()
                if succeeded
                else ("Verify `agy login` session and check redacted command output.",)
            ),
        )


@dataclass(frozen=True)
class ReviewerDecision:
    """Result contract for a future planner/reviewer runtime adapter."""

    adapter_name: str
    status: Literal["disabled", "approved", "changes_requested", "blocked"]
    summary: str
    cost_usd: float = 0.0


class ReviewerAdapter(ABC):
    """Interface for future GPT reviewer/planner integration (disabled by default)."""

    name: str
    enabled: bool = False

    @abstractmethod
    def review(self, report: WorkerReport, *, diff_summary: str = "") -> ReviewerDecision:
        """Inspect a worker report and return a structured review decision."""


class DisabledReviewerAdapter(ReviewerAdapter):
    """Default v1 reviewer boundary: no paid API calls, ChatGPT session required."""

    name = "disabled-gpt-boundary"
    enabled = False

    def review(self, report: WorkerReport, *, diff_summary: str = "") -> ReviewerDecision:
        return ReviewerDecision(
            adapter_name=self.name,
            status="disabled",
            summary=(
                "Free v1 does not provide an unattended GPT runtime; open a ChatGPT "
                "session with the GitHub connector to review commits/PRs."
            ),
            cost_usd=0.0,
        )
