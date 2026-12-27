"""Strict parser and validator for ADOMO Agent Bridge GitHub issues."""

from __future__ import annotations

import re
from typing import Iterable

from tools.agent_bridge.models import (
    BRIDGE_LABEL,
    STATE_READY,
    VALID_RISK_LEVELS,
    BridgeTask,
    GitHubIssue,
    RiskLevel,
    TaskValidationError,
    extract_bridge_state,
)

_HEADING_RE = re.compile(r"^\s{0,3}(?:#{1,6})\s+(.+?)\s*$")
_LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+(.*)$")
_REPO_BRANCH_INLINE_RE = re.compile(
    r"(?:repository|repo)\s*[:=]\s*`?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)`?"
    r".*?(?:target\s*branch|branch)\s*[:=]\s*`?([A-Za-z0-9_./-]+)`?",
    re.IGNORECASE | re.DOTALL,
)
_REPO_ONLY_RE = re.compile(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)")
_BRANCH_LINE_RE = re.compile(
    r"(?:target\s*branch|branch)\s*[:=]\s*`?([A-Za-z0-9_./-]+)`?",
    re.IGNORECASE,
)

_CANONICAL_HEADINGS: dict[str, str] = {
    "goal": "goal",
    "non-goals": "non_goals",
    "nongoals": "non_goals",
    "goal and non-goals": "goal_and_non_goals",
    "goals and non-goals": "goal_and_non_goals",
    "repository": "repository",
    "exact repository": "repository",
    "target branch": "target_branch",
    "branch": "target_branch",
    "exact repository and target branch": "repo_and_branch",
    "repository and target branch": "repo_and_branch",
    "allowed paths": "allowed_paths",
    "forbidden paths": "forbidden_paths",
    "acceptance criteria": "acceptance_criteria",
    "required test commands": "required_test_commands",
    "test commands": "required_test_commands",
    "risk level": "risk_level",
    "risk": "risk_level",
    "approval requirement": "approval_requirement",
    "worker report format": "worker_report_format",
}

_FORBIDDEN_BROAD_ALLOWED_PATTERNS = frozenset({"*", "**", "/", ".", "./", "./*"})


def _normalize_heading(raw: str) -> str:
    cleaned = re.sub(r"[`*_:]+", "", raw).strip().lower()
    cleaned = re.sub(r"\s+", " ", cleaned)
    return _CANONICAL_HEADINGS.get(cleaned, cleaned)


def _split_sections(body: str) -> dict[str, str]:
    sections: dict[str, list[str]] = {}
    current_key: str | None = None

    for line in body.splitlines():
        heading_match = _HEADING_RE.match(line)
        if heading_match:
            current_key = _normalize_heading(heading_match.group(1))
            sections.setdefault(current_key, [])
            continue
        if current_key is not None:
            sections[current_key].append(line)

    return {key: "\n".join(lines).strip() for key, lines in sections.items()}


def _strip_wrapping_code(value: str) -> str:
    text = value.strip()
    if text.startswith("`") and text.endswith("`") and len(text) >= 2:
        return text[1:-1].strip()
    return text


def _extract_list_items(section_text: str) -> tuple[str, ...]:
    items: list[str] = []
    for raw_line in section_text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        match = _LIST_ITEM_RE.match(line)
        item = match.group(1).strip() if match else line
        item = _strip_wrapping_code(item)
        if item and not item.startswith("<!--"):
            items.append(item)
    return tuple(items)


def _parse_goal_and_non_goals(sections: dict[str, str]) -> tuple[str, str]:
    if "goal" in sections and "non_goals" in sections:
        goal = sections["goal"].strip()
        non_goals = sections["non_goals"].strip()
        if goal and non_goals:
            return goal, non_goals

    combined = sections.get("goal_and_non_goals", "").strip()
    if not combined:
        raise TaskValidationError(
            "Missing required section: 'Goal and non-goals' (or separate 'Goal' and 'Non-goals')."
        )

    goal_lines: list[str] = []
    non_goal_lines: list[str] = []
    mode: str | None = None
    for line in combined.splitlines():
        lowered = line.strip().lstrip("-*+ ").strip().lower()
        if lowered.startswith("non-goal") or lowered.startswith("non goal") or lowered.startswith("**non-goal"):
            mode = "non_goals"
            content = line.split(":", 1)[1].strip() if ":" in line else ""
            if content:
                non_goal_lines.append(content)
            continue
        if lowered.startswith("goal") or lowered.startswith("**goal"):
            mode = "goal"
            content = line.split(":", 1)[1].strip() if ":" in line else ""
            if content:
                goal_lines.append(content)
            continue
        if mode == "non_goals":
            non_goal_lines.append(line)
        else:
            goal_lines.append(line)

    goal = "\n".join(goal_lines).strip()
    non_goals = "\n".join(non_goal_lines).strip()
    if not goal or not non_goals:
        raise TaskValidationError(
            "'Goal and non-goals' section must explicitly state both Goal and Non-goals."
        )
    return goal, non_goals


def _parse_repo_and_branch(sections: dict[str, str]) -> tuple[str, str]:
    if "repository" in sections and "target_branch" in sections:
        repo_match = _REPO_ONLY_RE.search(sections["repository"])
        repo = repo_match.group(1) if repo_match else ""
        branch = _strip_wrapping_code(
            sections["target_branch"].splitlines()[0].split(":")[-1].strip()
        )
        if repo and branch:
            return repo, branch

    combined = sections.get("repo_and_branch", "")
    if combined:
        inline = _REPO_BRANCH_INLINE_RE.search(combined)
        if inline:
            return inline.group(1).strip(), inline.group(2).strip()
        repo_match = _REPO_ONLY_RE.search(combined)
        branch_match = _BRANCH_LINE_RE.search(combined)
        if repo_match and branch_match:
            return repo_match.group(1).strip(), branch_match.group(1).strip()

    raise TaskValidationError(
        "Missing required section: 'Exact repository and target branch' "
        "(must identify owner/repo and target branch)."
    )


def _normalize_path_pattern(pattern: str) -> str:
    cleaned = _strip_wrapping_code(pattern).strip().lstrip("./")
    return cleaned.replace("\\", "/")


def _validate_path_scope(allowed: tuple[str, ...], forbidden: tuple[str, ...]) -> None:
    if not allowed:
        raise TaskValidationError("Missing required items in 'Allowed paths'.")
    if not forbidden:
        raise TaskValidationError("Missing required items in 'Forbidden paths'.")

    for raw in allowed:
        norm = _normalize_path_pattern(raw)
        if not norm or norm in _FORBIDDEN_BROAD_ALLOWED_PATTERNS or norm.startswith(".."):
            raise TaskValidationError(
                f"Overly broad or unsafe allowed path pattern: {raw!r}"
            )

    normalized_forbidden = {_normalize_path_pattern(p).rstrip("/*") for p in forbidden}
    for raw in allowed:
        norm_allowed = _normalize_path_pattern(raw).rstrip("/*")
        if norm_allowed in normalized_forbidden:
            raise TaskValidationError(
                f"Scope conflict: allowed path {raw!r} also appears in 'Forbidden paths'."
            )


def _parse_risk_level(raw_risk: str) -> RiskLevel:
    cleaned = _strip_wrapping_code(raw_risk).strip().lower()
    for line in cleaned.splitlines():
        candidate = line.strip(" -*`.").lower()
        if candidate.startswith("risk level:"):
            candidate = candidate.split(":", 1)[1].strip()
        if candidate in VALID_RISK_LEVELS:
            return candidate  # type: ignore[return-value]
    raise TaskValidationError(
        "Section 'Risk level' must be one of: low, medium, high."
    )


def parse_task_body(issue: GitHubIssue) -> BridgeTask:
    """Parse and validate a GitHubIssue body into a BridgeTask without checking labels."""
    if not issue.body or not issue.body.strip():
        raise TaskValidationError(f"Issue #{issue.number} has an empty body.")

    sections = _split_sections(issue.body)
    goal, non_goals = _parse_goal_and_non_goals(sections)
    repository, target_branch = _parse_repo_and_branch(sections)

    allowed_paths = _extract_list_items(sections.get("allowed_paths", ""))
    forbidden_paths = _extract_list_items(sections.get("forbidden_paths", ""))
    _validate_path_scope(allowed_paths, forbidden_paths)

    acceptance_criteria = _extract_list_items(sections.get("acceptance_criteria", ""))
    if not acceptance_criteria:
        raise TaskValidationError("Missing required items in 'Acceptance criteria'.")

    required_test_commands = _extract_list_items(
        sections.get("required_test_commands", "")
    )
    if not required_test_commands:
        raise TaskValidationError("Missing required items in 'Required test commands'.")

    risk_level = _parse_risk_level(sections.get("risk_level", ""))

    approval_requirement = sections.get("approval_requirement", "").strip()
    if not approval_requirement:
        raise TaskValidationError("Missing required section: 'Approval requirement'.")

    worker_report_format = sections.get("worker_report_format", "").strip()
    if not worker_report_format:
        raise TaskValidationError("Missing required section: 'Worker report format'.")

    state_label = extract_bridge_state(issue.labels)

    return BridgeTask(
        issue_number=issue.number,
        title=issue.title,
        html_url=issue.html_url,
        state_label=state_label,
        goal=goal,
        non_goals=non_goals,
        repository=repository,
        target_branch=target_branch,
        allowed_paths=allowed_paths,
        forbidden_paths=forbidden_paths,
        acceptance_criteria=acceptance_criteria,
        required_test_commands=required_test_commands,
        risk_level=risk_level,
        approval_requirement=approval_requirement,
        worker_report_format=worker_report_format,
    )


def validate_task_issue(
    issue: GitHubIssue,
    *,
    expected_repo: str | None = None,
    expected_branch: str | None = None,
    require_ready_label: bool = True,
) -> BridgeTask:
    """Validate issue state, labels, repository/branch scope, and task body schema."""
    if issue.state.strip().lower() != "open":
        raise TaskValidationError(
            f"Issue #{issue.number} must be open (got {issue.state!r})."
        )

    normalized_labels: Iterable[str] = (
        label.strip().lower() for label in issue.labels if label
    )
    label_set = set(normalized_labels)

    if BRIDGE_LABEL not in label_set:
        raise TaskValidationError(
            f"Issue #{issue.number} is missing required label {BRIDGE_LABEL!r}."
        )

    state_label = extract_bridge_state(label_set)
    if require_ready_label and state_label != STATE_READY:
        raise TaskValidationError(
            f"Issue #{issue.number} is not authorized for execution: expected label "
            f"{STATE_READY!r}, found {state_label!r}."
        )

    task = parse_task_body(issue)

    if expected_repo and task.repository.lower() != expected_repo.strip().lower():
        raise TaskValidationError(
            f"Repository mismatch on issue #{issue.number}: task specifies "
            f"{task.repository!r}, expected {expected_repo!r}."
        )

    if expected_branch and task.target_branch != expected_branch.strip():
        raise TaskValidationError(
            f"Target branch mismatch on issue #{issue.number}: task specifies "
            f"{task.target_branch!r}, expected {expected_branch!r}."
        )

    return task
