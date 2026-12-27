"""Unit and end-to-end tests for ADOMO Agent Bridge Free v1."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from tools.agent_bridge.executors import (
    AgyCliExecutor,
    DisabledReviewerAdapter,
    NoopExecutor,
    TaskExecutor,
)
from tools.agent_bridge.github_client import GitHubIssuesClient
from tools.agent_bridge.models import (
    BRIDGE_LABEL,
    STATE_BLOCKED,
    STATE_DONE,
    STATE_READY,
    STATE_REVIEW,
    STATE_RUNNING,
    BridgeTask,
    ExecutionResult,
    ExecutorError,
    GitHubAPIError,
    GitHubIssue,
    InvalidStateTransitionError,
    TaskValidationError,
    WorkerReport,
    validate_transition,
)
from tools.agent_bridge.parser import validate_task_issue
from tools.agent_bridge.preflight import is_path_allowed, run_preflight
from tools.agent_bridge.redaction import redact_mapping, redact_text
from tools.agent_bridge.worker import (
    AgentBridgeWorker,
    StateMachineTracker,
    _report_to_dict,
    main,
)

VALID_ISSUE_BODY = """
## Goal and non-goals
- Goal: Build a harmless documentation/test helper for Agent Bridge validation.
- Non-goals: Do not touch ecotrace runtime, databases, or deployment configs.

## Exact repository and target branch
- Repository: `josheworks/EcoTrace-AI`
- Target branch: `feat/adomo-agent-bridge-free`

## Allowed paths
- `tools/agent_bridge/**`
- `docs/agent-bridge/**`
- `tests/test_agent_bridge*.py`

## Forbidden paths
- `ecotrace/**`
- `.env`
- `Dockerfile`

## Acceptance criteria
- Dry-run validates task schema and worktree preconditions.
- Tests pass without mutating unrelated worktrees.

## Required test commands
- `pytest tests/test_agent_bridge.py -v`

## Risk level
low

## Approval requirement
Human approval required before merge or deployment.

## Worker report format
Commands, exit codes, changed files, commit SHA, and known gaps.
""".strip()


def _make_issue(
    *,
    number: int = 99,
    title: str = "Harmless Agent Bridge Test Issue",
    body: str = VALID_ISSUE_BODY,
    state: str = "open",
    labels: tuple[str, ...] = (BRIDGE_LABEL, STATE_READY),
) -> GitHubIssue:
    return GitHubIssue(
        number=number,
        title=title,
        body=body,
        state=state,
        labels=labels,
        html_url=f"https://github.com/josheworks/EcoTrace-AI/issues/{number}",
        updated_at="2026-12-28T00:00:00Z",
        author="josheworks",
    )


def _init_git_repo(tmp_path: Path, *, branch: str = "feat/adomo-agent-bridge-free") -> Path:
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    subprocess.run(["git", "init", "-b", branch], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "config", "user.name", "Test User"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "config", "user.email", "test@example.com"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    (repo_dir / "README.md").write_text("clean repo\n", encoding="utf-8")
    subprocess.run(["git", "add", "README.md"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(
        ["git", "commit", "-m", "initial commit"],
        cwd=repo_dir,
        check=True,
        capture_output=True,
    )
    return repo_dir


# ---------------------------------------------------------------------------
# 1. Task parsing & malformed task rejection
# ---------------------------------------------------------------------------


def test_validate_task_issue_accepts_valid_contract() -> None:
    issue = _make_issue()
    task = validate_task_issue(issue, expected_repo="josheworks/EcoTrace-AI")
    assert task.issue_number == 99
    assert task.repository == "josheworks/EcoTrace-AI"
    assert task.target_branch == "feat/adomo-agent-bridge-free"
    assert task.risk_level == "low"
    assert "tools/agent_bridge/**" in task.allowed_paths
    assert "ecotrace/**" in task.forbidden_paths


def test_validate_task_issue_rejects_missing_ready_label() -> None:
    issue = _make_issue(labels=(BRIDGE_LABEL,))
    with pytest.raises(TaskValidationError, match="bridge state label"):
        validate_task_issue(issue)


def test_validate_task_issue_rejects_non_ready_state_label() -> None:
    issue = _make_issue(labels=(BRIDGE_LABEL, STATE_REVIEW))
    with pytest.raises(TaskValidationError, match="not authorized for execution"):
        validate_task_issue(issue)


def test_validate_task_issue_rejects_ambiguous_state_labels() -> None:
    issue = _make_issue(labels=(BRIDGE_LABEL, STATE_READY, STATE_RUNNING))
    with pytest.raises(TaskValidationError, match="ambiguous multiple"):
        validate_task_issue(issue)


def test_validate_task_issue_rejects_missing_required_sections() -> None:
    malformed_body = "## Goal and non-goals\n- Goal: Something\n- Non-goals: Nothing\n"
    issue = _make_issue(body=malformed_body)
    with pytest.raises(TaskValidationError):
        validate_task_issue(issue)


def test_validate_task_issue_rejects_invalid_risk_level() -> None:
    bad_body = VALID_ISSUE_BODY.replace("## Risk level\nlow", "## Risk level\nextreme")
    issue = _make_issue(body=bad_body)
    with pytest.raises(TaskValidationError, match="Risk level"):
        validate_task_issue(issue)


def test_validate_task_issue_rejects_overbroad_allowed_paths() -> None:
    bad_body = VALID_ISSUE_BODY.replace("- `tools/agent_bridge/**`", "- `**`")
    issue = _make_issue(body=bad_body)
    with pytest.raises(TaskValidationError, match="Overly broad"):
        validate_task_issue(issue)


def test_validate_task_issue_rejects_repo_and_branch_mismatch() -> None:
    issue = _make_issue()
    with pytest.raises(TaskValidationError, match="Repository mismatch"):
        validate_task_issue(issue, expected_repo="other/repo")
    with pytest.raises(TaskValidationError, match="Target branch mismatch"):
        validate_task_issue(issue, expected_branch="main")


# ---------------------------------------------------------------------------
# 2. State machine transitions
# ---------------------------------------------------------------------------


def test_state_machine_allows_valid_lifecycle_and_rejects_illegal_jumps() -> None:
    tracker = StateMachineTracker(
        issue_number=5, initial_state=STATE_READY, worker_id="worker@host"
    )
    tracker.transition(STATE_RUNNING, reason="claimed")
    tracker.transition(STATE_REVIEW, reason="ready for review")
    tracker.transition(STATE_DONE, reason="accepted")
    assert tracker.current_state == STATE_DONE
    assert [rec.to_state for rec in tracker.history] == [
        STATE_RUNNING,
        STATE_REVIEW,
        STATE_DONE,
    ]

    with pytest.raises(InvalidStateTransitionError):
        validate_transition(STATE_READY, STATE_DONE)
    with pytest.raises(InvalidStateTransitionError):
        tracker.transition(STATE_RUNNING, reason="cannot reopen done")


# ---------------------------------------------------------------------------
# 3. Dirty-worktree refusal & allowed/forbidden path enforcement
# ---------------------------------------------------------------------------


def test_preflight_refuses_dirty_modified_and_untracked_worktree(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    issue = _make_issue()
    task = validate_task_issue(issue)

    clean_res = run_preflight(task, repo)
    assert clean_res.ok is True
    assert clean_res.worktree is not None
    assert clean_res.worktree.is_clean is True

    # Introduce uncommitted modification + untracked file; preflight must refuse without stashing.
    (repo / "README.md").write_text("dirty edit\n", encoding="utf-8")
    (repo / "untracked.txt").write_text("keep me\n", encoding="utf-8")

    dirty_res = run_preflight(task, repo)
    assert dirty_res.ok is False
    assert any("dirty" in err.lower() for err in dirty_res.errors)
    assert (repo / "README.md").read_text(encoding="utf-8") == "dirty edit\n"
    assert (repo / "untracked.txt").exists()


def test_preflight_refuses_branch_and_head_mismatch(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path, branch="main")
    issue = _make_issue()
    task = validate_task_issue(issue)

    res = run_preflight(task, repo)
    assert res.ok is False
    assert any("branch mismatch" in err.lower() for err in res.errors)

    res_head = run_preflight(
        task,
        repo,
        expected_branch="main",
        expected_head="0000000000000000000000000000000000000000",
    )
    assert res_head.ok is False
    assert any("head mismatch" in err.lower() for err in res_head.errors)


def test_path_scope_enforces_allowed_and_forbidden_paths(tmp_path: Path) -> None:
    repo = _init_git_repo(tmp_path)
    task = validate_task_issue(_make_issue())

    assert is_path_allowed("tools/agent_bridge/worker.py", task.allowed_paths, task.forbidden_paths)
    assert is_path_allowed("tests/test_agent_bridge.py", task.allowed_paths, task.forbidden_paths)
    assert not is_path_allowed("ecotrace/platform/api.py", task.allowed_paths, task.forbidden_paths)
    assert not is_path_allowed(".env", task.allowed_paths, task.forbidden_paths)

    bad_scope = run_preflight(task, repo, changed_files=["ecotrace/platform/api.py"])
    assert bad_scope.ok is False
    assert any("violates task allowed/forbidden path scope" in err for err in bad_scope.errors)


# ---------------------------------------------------------------------------
# 4. Secret redaction
# ---------------------------------------------------------------------------


def test_secret_redaction_scrubs_tokens_keys_urls_and_env_vars() -> None:
    sample = (
        "GITHUB_TOKEN=ghp_1234567890abcdef123456\n"
        "OPENAI_API_KEY=sk-proj-abcdefghijklmnopqrstuvwxyz123456\n"
        "DATABASE_URL=postgresql://admin:supersecret@db.internal:5432/adomo\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.payload.sig\n"
        "https://user:s3cr3tPass@github.com/josheworks/EcoTrace-AI.git\n"
    )
    redacted = redact_text(sample)
    assert "ghp_1234567890abcdef123456" not in redacted
    assert "sk-proj-abcdefghijklmnopqrstuvwxyz123456" not in redacted
    assert "supersecret" not in redacted
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted
    assert "s3cr3tPass" not in redacted
    assert "[REDACTED]" in redacted

    mapped = redact_mapping({"api_key": "raw-value", "safe": "ok", "nested": {"token": "abc"}})
    assert mapped["api_key"] == "[REDACTED]"
    assert mapped["nested"]["token"] == "[REDACTED]"
    assert mapped["safe"] == "ok"


# ---------------------------------------------------------------------------
# 5. Executor & Reviewer boundary safety
# ---------------------------------------------------------------------------


def test_agy_cli_executor_dry_run_never_executes_and_uses_verified_flags(tmp_path: Path) -> None:
    called = False

    def fake_runner(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        nonlocal called
        called = True
        return subprocess.CompletedProcess(args[0], 0, stdout="{}", stderr="")

    task = validate_task_issue(_make_issue())
    executor = AgyCliExecutor(
        binary_path="/usr/bin/env",
        mode="plan",
        sandbox=True,
        allow_execute=True,
        runner=fake_runner,
    )
    res = executor.execute(task, tmp_path, dry_run=True)
    assert called is False
    assert res.status == "dry_run"
    assert "--print" in res.handoff_instruction
    assert "--sandbox" in res.handoff_instruction
    assert "--dangerously-skip-permissions" not in res.handoff_instruction


def test_disabled_reviewer_adapter_makes_no_api_calls() -> None:
    adapter = DisabledReviewerAdapter()
    assert adapter.enabled is False
    report = WorkerReport(
        issue_number=99,
        repository="josheworks/EcoTrace-AI",
        target_branch="feat/adomo-agent-bridge-free",
        dry_run=True,
        final_state=STATE_REVIEW,
        worker_id="test",
        timestamp_utc="2026-12-28T00:00:00Z",
        preflight=None,
        execution=None,
    )
    decision = adapter.review(report)
    assert decision.status == "disabled"
    assert decision.cost_usd == 0.0
    assert "ChatGPT" in decision.summary


# ---------------------------------------------------------------------------
# 6. GitHub discovery & harmless End-to-End worker run with NoopExecutor
# ---------------------------------------------------------------------------


def test_github_client_filters_prs_and_respects_rate_limits() -> None:
    payload = [
        {
            "number": 5,
            "title": "Bridge Task",
            "body": VALID_ISSUE_BODY,
            "state": "open",
            "labels": [{"name": BRIDGE_LABEL}, {"name": STATE_READY}],
            "html_url": "https://github.com/josheworks/EcoTrace-AI/issues/5",
        },
        {
            "number": 6,
            "title": "PR should be excluded",
            "body": "",
            "state": "open",
            "labels": [{"name": BRIDGE_LABEL}],
            "pull_request": {"url": "https://api.github.com/repos/x/y/pulls/6"},
        },
    ]

    def transport(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
        return 200, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "1900000000"}, json.dumps(payload)

    client = GitHubIssuesClient(transport=transport)
    issues = client.list_bridge_issues("josheworks/EcoTrace-AI")
    assert [i.number for i in issues] == [5]
    assert client.last_rate_limit.remaining == 0

    # Subsequent call fails cleanly instead of ignoring exhausted rate limit header
    with pytest.raises(GitHubAPIError, match="rate limit exhausted"):
        client.get_issue("josheworks/EcoTrace-AI", 5)


def test_e2e_harmless_test_issue_with_noop_executor(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    repo_dir = _init_git_repo(tmp_path)
    issue_payload = {
        "number": 101,
        "title": "Harmless E2E Dry-Run Test Issue",
        "body": VALID_ISSUE_BODY + "\n<!-- token leak check: ghp_secret1234567890abcdef -->",
        "state": "open",
        "labels": [{"name": BRIDGE_LABEL}, {"name": STATE_READY}],
        "html_url": "https://github.com/josheworks/EcoTrace-AI/issues/101",
        "updated_at": "2026-12-28T00:00:00Z",
        "user": {"login": "josheworks"},
    }

    def transport(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
        if url.endswith("/issues/101"):
            return 200, {"X-RateLimit-Remaining": "58"}, json.dumps(issue_payload)
        return 404, {}, json.dumps({"message": "Not Found"})

    client = GitHubIssuesClient(transport=transport)
    worker = AgentBridgeWorker(
        github_client=client,
        executor=NoopExecutor(),
        reviewer=DisabledReviewerAdapter(),
        worker_id="e2e-worker@local",
    )

    # Default dry-run E2E
    report = worker.process_issue(
        "josheworks/EcoTrace-AI",
        101,
        repo_dir,
        dry_run=True,
        execute=False,
    )
    assert report.dry_run is True
    assert report.preflight is not None and report.preflight.ok is True
    assert report.execution is not None and report.execution.status == "dry_run"
    assert report.final_state == STATE_REVIEW
    assert report.reviewer_status == "disabled"
    assert [t.to_state for t in report.transitions] == [STATE_RUNNING, STATE_REVIEW]
    rendered = report.to_markdown()
    assert "ghp_secret1234567890abcdef" not in rendered
    assert "ADOMO Agent Bridge Report" in rendered

    # CLI help check (dry-run default)
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
    captured = capsys.readouterr()
    assert "--execute" in captured.out


# ---------------------------------------------------------------------------
# 7. Security remediation: post-execution Git diff, exceptions & safeguards
# ---------------------------------------------------------------------------


def _single_issue_client(issue_payload: dict[str, Any]) -> GitHubIssuesClient:
    def transport(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, str], str]:
        if url.endswith(f"/issues/{issue_payload['number']}"):
            return 200, {"X-RateLimit-Remaining": "50"}, json.dumps(issue_payload)
        return 404, {}, json.dumps({"message": "Not Found"})

    return GitHubIssuesClient(transport=transport)


def _sample_issue_payload(*, number: int = 102, body: str = VALID_ISSUE_BODY) -> dict[str, Any]:
    return {
        "number": number,
        "title": "Bridge Security Remediation Test",
        "body": body,
        "state": "open",
        "labels": [{"name": BRIDGE_LABEL}, {"name": STATE_READY}],
        "html_url": f"https://github.com/josheworks/EcoTrace-AI/issues/{number}",
        "updated_at": "2026-12-28T00:00:00Z",
        "user": {"login": "josheworks"},
    }


class _CallableExecutor(TaskExecutor):
    name = "callable-test-executor"

    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def execute(
        self,
        task: BridgeTask,
        worktree_path: Path,
        *,
        dry_run: bool = True,
    ) -> ExecutionResult:
        return self._fn(task, worktree_path, dry_run)


def test_post_execution_blocks_out_of_scope_and_forbidden_git_diff(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    client = _single_issue_client(_sample_issue_payload(number=102))

    def rogue_out_of_scope(_task: BridgeTask, wt: Path, _dry_run: bool) -> ExecutionResult:
        (wt / "scripts").mkdir(exist_ok=True)
        (wt / "scripts" / "unapproved.py").write_text("print('oops')\n", encoding="utf-8")
        return ExecutionResult(
            executor_name="rogue",
            status="executed",
            dry_run=False,
            summary="Modified files cleanly.",
            changed_files=(),  # Lies / omits changed files
        )

    worker = AgentBridgeWorker(github_client=client, executor=_CallableExecutor(rogue_out_of_scope))
    report = worker.process_issue("josheworks/EcoTrace-AI", 102, repo_dir, dry_run=False, execute=True)
    assert report.final_state == STATE_BLOCKED
    assert report.post_check is not None and report.post_check.ok is False
    assert "scripts/unapproved.py" in report.post_check.changed_files
    assert any("scripts/unapproved.py" in err for err in report.errors)
    assert [t.to_state for t in report.transitions] == [STATE_RUNNING, STATE_BLOCKED]
    # Worktree evidence is preserved (never auto-cleaned/reset)
    assert (repo_dir / "scripts" / "unapproved.py").exists()


def test_post_execution_blocks_forbidden_path_even_if_committed(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    client = _single_issue_client(_sample_issue_payload(number=103))

    def commit_forbidden(_task: BridgeTask, wt: Path, _dry_run: bool) -> ExecutionResult:
        (wt / "ecotrace").mkdir(exist_ok=True)
        (wt / "ecotrace" / "secret.py").write_text("SECRET = 1\n", encoding="utf-8")
        subprocess.run(["git", "add", "ecotrace/secret.py"], cwd=wt, check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "sneaky forbidden commit"], cwd=wt, check=True, capture_output=True)
        return ExecutionResult(
            executor_name="rogue-committer",
            status="executed",
            dry_run=False,
            summary="Completed task.",
        )

    worker = AgentBridgeWorker(github_client=client, executor=_CallableExecutor(commit_forbidden))
    report = worker.process_issue("josheworks/EcoTrace-AI", 103, repo_dir, dry_run=False, execute=True)
    assert report.final_state == STATE_BLOCKED
    assert report.post_check is not None and report.post_check.ok is False
    assert "ecotrace/secret.py" in report.post_check.changed_files
    assert any("ecotrace/secret.py" in err for err in report.errors)
    assert report.execution is not None and report.execution.commit_sha == report.post_check.head_sha
    assert [t.to_state for t in report.transitions] == [STATE_RUNNING, STATE_BLOCKED]


def test_post_execution_blocks_symlink_escape_to_forbidden_path(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    (repo_dir / "ecotrace").mkdir()
    (repo_dir / "ecotrace" / "core.py").write_text("CORE = True\n", encoding="utf-8")
    subprocess.run(["git", "add", "ecotrace/core.py"], cwd=repo_dir, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "add core"], cwd=repo_dir, check=True, capture_output=True)

    client = _single_issue_client(_sample_issue_payload(number=104))

    def create_symlink(_task: BridgeTask, wt: Path, _dry_run: bool) -> ExecutionResult:
        (wt / "tools" / "agent_bridge").mkdir(parents=True, exist_ok=True)
        (wt / "tools" / "agent_bridge" / "leak_link.py").symlink_to("../../ecotrace/core.py")
        return ExecutionResult(executor_name="symlink", status="executed", dry_run=False, summary="Done")

    worker = AgentBridgeWorker(github_client=client, executor=_CallableExecutor(create_symlink))
    report = worker.process_issue("josheworks/EcoTrace-AI", 104, repo_dir, dry_run=False, execute=True)
    assert report.final_state == STATE_BLOCKED
    assert report.post_check is not None and report.post_check.ok is False
    assert any("Symlink" in err for err in report.errors)


def test_post_execution_allows_in_scope_modification_and_records_real_files(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    client = _single_issue_client(_sample_issue_payload(number=105))

    def valid_edit(_task: BridgeTask, wt: Path, _dry_run: bool) -> ExecutionResult:
        (wt / "tools" / "agent_bridge").mkdir(parents=True, exist_ok=True)
        (wt / "tools" / "agent_bridge" / "helper.py").write_text("VALUE = 1\n", encoding="utf-8")
        return ExecutionResult(
            executor_name="valid",
            status="executed",
            dry_run=False,
            summary="Added helper module.",
        )

    worker = AgentBridgeWorker(github_client=client, executor=_CallableExecutor(valid_edit))
    report = worker.process_issue("josheworks/EcoTrace-AI", 105, repo_dir, dry_run=False, execute=True)
    assert report.final_state == STATE_REVIEW
    assert report.post_check is not None and report.post_check.ok is True
    assert report.execution is not None
    assert "tools/agent_bridge/helper.py" in report.execution.changed_files
    assert [t.to_state for t in report.transitions] == [STATE_RUNNING, STATE_REVIEW]


def test_executor_exception_is_caught_redacted_and_marked_blocked(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    client = _single_issue_client(_sample_issue_payload(number=106))

    def crashing_executor(_task: BridgeTask, _wt: Path, _dry_run: bool) -> ExecutionResult:
        raise RuntimeError(
            "API failure with ghp_1234567890abcdef123456 and sk-proj-abcdefghijklmnopqrstuvwxyz123456"
        )

    worker = AgentBridgeWorker(github_client=client, executor=_CallableExecutor(crashing_executor))
    report = worker.process_issue("josheworks/EcoTrace-AI", 106, repo_dir, dry_run=False, execute=True)
    assert report.final_state == STATE_BLOCKED
    assert report.execution is not None and report.execution.status == "failed"
    assert [t.to_state for t in report.transitions] == [STATE_RUNNING, STATE_BLOCKED]

    markdown = report.to_markdown()
    as_dict = _report_to_dict(report)
    serialized = json.dumps(as_dict)
    for secret in ("ghp_1234567890abcdef123456", "sk-proj-abcdefghijklmnopqrstuvwxyz123456"):
        assert secret not in markdown
        assert secret not in serialized
    assert "[REDACTED]" in markdown


def test_execution_safeguards_block_missing_opt_in_missing_agy_and_high_risk(tmp_path: Path) -> None:
    repo_dir = _init_git_repo(tmp_path)
    client = _single_issue_client(_sample_issue_payload(number=107))

    # 1. Non-plan mode without sandbox must be rejected at construction
    with pytest.raises(ExecutorError, match="require --sandbox"):
        AgyCliExecutor(mode="accept-edits", sandbox=False)

    # 2. Missing allow_execute opt-in when dry_run=False fails instead of entering STATE_REVIEW
    worker_no_opt_in = AgentBridgeWorker(
        github_client=client,
        executor=AgyCliExecutor(mode="plan", sandbox=True, allow_execute=False),
    )
    res1 = worker_no_opt_in.process_issue("josheworks/EcoTrace-AI", 107, repo_dir, dry_run=False, execute=True)
    assert res1.final_state == STATE_BLOCKED
    assert res1.execution is not None and res1.execution.status == "failed"

    # 3. Missing agy binary during live execution fails cleanly into STATE_BLOCKED
    worker_missing_bin = AgentBridgeWorker(
        github_client=client,
        executor=AgyCliExecutor(
            binary_path=str(tmp_path / "nonexistent-agy"),
            mode="plan",
            sandbox=True,
            allow_execute=True,
        ),
    )
    res2 = worker_missing_bin.process_issue("josheworks/EcoTrace-AI", 107, repo_dir, dry_run=False, execute=True)
    assert res2.final_state == STATE_BLOCKED
    assert res2.execution is not None and res2.execution.status == "failed"

    # 4. Non-zero agy exit code transitions to STATE_BLOCKED
    def failing_runner(*args: Any, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(args[0], 2, stdout="", stderr="error with ghp_abcdef1234567890abcd")

    worker_nonzero = AgentBridgeWorker(
        github_client=client,
        executor=AgyCliExecutor(
            binary_path="/usr/bin/env",
            mode="plan",
            sandbox=True,
            allow_execute=True,
            runner=failing_runner,
        ),
    )
    res3 = worker_nonzero.process_issue("josheworks/EcoTrace-AI", 107, repo_dir, dry_run=False, execute=True)
    assert res3.final_state == STATE_BLOCKED
    assert "ghp_abcdef1234567890abcd" not in res3.to_markdown()

    # 5. High-risk issue is refused unless allow_high_risk=True
    high_risk_body = VALID_ISSUE_BODY.replace("## Risk level\nlow", "## Risk level\nhigh")
    hr_client = _single_issue_client(_sample_issue_payload(number=108, body=high_risk_body))
    worker_hr = AgentBridgeWorker(
        github_client=hr_client,
        executor=_CallableExecutor(lambda *_a: ExecutionResult("noop-like", "executed", False, "should not run")),
    )
    res4 = worker_hr.process_issue("josheworks/EcoTrace-AI", 108, repo_dir, dry_run=False, execute=True)
    assert res4.final_state == STATE_BLOCKED
    assert res4.execution is None
    assert any("high-risk" in err.lower() for err in res4.errors)
