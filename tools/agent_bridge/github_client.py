"""Read-only GitHub Issues discovery client for ADOMO Agent Bridge."""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Sequence

from tools.agent_bridge.models import BRIDGE_LABEL, STATE_READY, GitHubAPIError, GitHubIssue
from tools.agent_bridge.redaction import redact_text

GITHUB_API_BASE = "https://api.github.com"
DEFAULT_USER_AGENT = "adomo-agent-bridge-free/1.0"


@dataclass(frozen=True)
class RateLimitInfo:
    """Rate limit metadata parsed from GitHub REST API headers."""

    limit: int | None = None
    remaining: int | None = None
    reset_epoch: int | None = None
    retry_after_seconds: int | None = None


def _parse_int_header(headers: Any, name: str) -> int | None:
    if headers is None:
        return None
    raw = headers.get(name)
    if raw is None:
        return None
    try:
        return int(str(raw).strip())
    except ValueError:
        return None


def extract_rate_limit(headers: Any) -> RateLimitInfo:
    """Extract GitHub REST rate limit headers safely."""
    return RateLimitInfo(
        limit=_parse_int_header(headers, "X-RateLimit-Limit"),
        remaining=_parse_int_header(headers, "X-RateLimit-Remaining"),
        reset_epoch=_parse_int_header(headers, "X-RateLimit-Reset"),
        retry_after_seconds=_parse_int_header(headers, "Retry-After"),
    )


def _issue_from_payload(payload: dict[str, Any]) -> GitHubIssue:
    labels = tuple(
        str(lbl.get("name", "")).strip()
        for lbl in payload.get("labels", [])
        if isinstance(lbl, dict) and lbl.get("name")
    )
    user = payload.get("user") or {}
    author = str(user.get("login", "")) if isinstance(user, dict) else ""
    return GitHubIssue(
        number=int(payload["number"]),
        title=str(payload.get("title", "")),
        body=str(payload.get("body") or ""),
        state=str(payload.get("state", "")),
        labels=labels,
        html_url=str(payload.get("html_url", "")),
        updated_at=str(payload.get("updated_at", "")),
        author=author,
    )


TransportFn = Callable[[str, dict[str, str], float], tuple[int, dict[str, str], str]]


def _default_transport(
    url: str, headers: dict[str, str], timeout_seconds: float
) -> tuple[int, dict[str, str], str]:
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(request, timeout=timeout_seconds) as response:
            status = getattr(response, "status", 200)
            resp_headers = dict(response.headers.items())
            body = response.read().decode("utf-8", errors="replace")
            return status, resp_headers, body
    except urllib.error.HTTPError as exc:
        resp_headers = dict(exc.headers.items()) if exc.headers else {}
        body = exc.read().decode("utf-8", errors="replace") if exc.fp else str(exc)
        return exc.code, resp_headers, body
    except urllib.error.URLError as exc:
        raise GitHubAPIError(
            f"GitHub API request failed: {redact_text(str(exc.reason))}"
        ) from exc


class GitHubIssuesClient:
    """Public unauthenticated GitHub REST API client for reading task issues."""

    def __init__(
        self,
        *,
        api_base: str = GITHUB_API_BASE,
        timeout_seconds: float = 10.0,
        user_agent: str = DEFAULT_USER_AGENT,
        transport: TransportFn | None = None,
    ) -> None:
        self._api_base = api_base.rstrip("/")
        self._timeout_seconds = timeout_seconds
        self._user_agent = user_agent
        self._transport = transport or _default_transport
        self.last_rate_limit = RateLimitInfo()

    def _get_json(self, path: str, query: dict[str, str] | None = None) -> Any:
        url = f"{self._api_base}{path}"
        if query:
            url = f"{url}?{urllib.parse.urlencode(query)}"

        if (
            self.last_rate_limit.remaining is not None
            and self.last_rate_limit.remaining <= 0
        ):
            raise GitHubAPIError(
                "GitHub API unauthenticated rate limit exhausted; wait until reset "
                f"(reset_epoch={self.last_rate_limit.reset_epoch})."
            )

        headers = {
            "Accept": "application/vnd.github+json",
            "User-Agent": self._user_agent,
            "X-GitHub-Api-Version": "2022-11-28",
        }
        status, resp_headers, raw_body = self._transport(
            url, headers, self._timeout_seconds
        )
        self.last_rate_limit = extract_rate_limit(resp_headers)

        if status in (403, 429):
            raise GitHubAPIError(
                "GitHub API rate limit or access restriction encountered "
                f"(status={status}, remaining={self.last_rate_limit.remaining}, "
                f"retry_after={self.last_rate_limit.retry_after_seconds})."
            )
        if status >= 400:
            raise GitHubAPIError(
                f"GitHub API returned HTTP {status}: {redact_text(raw_body[:300])}"
            )

        try:
            return json.loads(raw_body)
        except json.JSONDecodeError as exc:
            raise GitHubAPIError(f"Invalid JSON returned by GitHub API: {exc}") from exc

    @staticmethod
    def _validate_repo(repo: str) -> tuple[str, str]:
        parts = [part.strip() for part in repo.split("/")]
        if len(parts) != 2 or not parts[0] or not parts[1]:
            raise GitHubAPIError(
                f"Invalid repository identifier {repo!r}; expected 'owner/repo'."
            )
        return parts[0], parts[1]

    def list_bridge_issues(
        self,
        repo: str,
        *,
        labels: Sequence[str] = (BRIDGE_LABEL, STATE_READY),
        state: str = "open",
        per_page: int = 30,
    ) -> list[GitHubIssue]:
        """List non-PR GitHub issues matching the specified labels."""
        owner, name = self._validate_repo(repo)
        query = {
            "state": state,
            "labels": ",".join(labels),
            "per_page": str(min(max(per_page, 1), 100)),
            "sort": "updated",
            "direction": "desc",
        }
        payload = self._get_json(f"/repos/{owner}/{name}/issues", query=query)
        if not isinstance(payload, list):
            raise GitHubAPIError("Expected a list from GitHub issues endpoint.")
        issues: list[GitHubIssue] = []
        for item in payload:
            if not isinstance(item, dict):
                continue
            # GitHub's /issues endpoint includes pull requests unless filtered out.
            if "pull_request" in item:
                continue
            issues.append(_issue_from_payload(item))
        return issues

    def get_issue(self, repo: str, issue_number: int) -> GitHubIssue:
        """Fetch a single GitHub issue by number."""
        if issue_number <= 0:
            raise GitHubAPIError(f"Issue number must be positive (got {issue_number}).")
        owner, name = self._validate_repo(repo)
        payload = self._get_json(f"/repos/{owner}/{name}/issues/{issue_number}")
        if not isinstance(payload, dict):
            raise GitHubAPIError("Expected an issue object from GitHub issues endpoint.")
        if "pull_request" in payload:
            raise GitHubAPIError(
                f"#{issue_number} is a pull request, not a bridge task issue."
            )
        return _issue_from_payload(payload)
