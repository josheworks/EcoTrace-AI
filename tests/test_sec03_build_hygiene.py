"""Regression checks for SEC-03 Docker build-context and workspace hygiene."""

from __future__ import annotations

from pathlib import Path, PurePosixPath
import re
import subprocess
import unittest


REPO_ROOT = Path(__file__).resolve().parent.parent


def _parse_dockerignore(path: Path) -> list[tuple[bool, str]]:
    """Parse non-empty non-comment rules from a .dockerignore file."""
    rules: list[tuple[bool, str]] = []
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        pattern = line[1:].strip() if negated else line
        pattern = pattern.lstrip("/")
        if pattern:
            rules.append((negated, pattern))
    return rules


def _pattern_to_regex(pattern: str) -> re.Pattern[str]:
    """Compile a Docker/BuildKit-style .dockerignore pattern to a path regex."""
    norm = pattern.rstrip("/")
    is_dir_only = pattern.endswith("/")
    tokens: list[str] = []
    i = 0
    while i < len(norm):
        if norm.startswith("**/", i):
            tokens.append("(?:.*/)?")
            i += 3
        elif norm.startswith("**", i):
            tokens.append(".*")
            i += 2
        elif norm[i] == "*":
            tokens.append("[^/]*")
            i += 1
        elif norm[i] == "?":
            tokens.append("[^/]")
            i += 1
        else:
            tokens.append(re.escape(norm[i]))
            i += 1
    body = "".join(tokens)
    if is_dir_only:
        return re.compile(rf"^(?:{body})/.*$")
    return re.compile(rf"^(?:{body})(?:/.*)?$")


def _is_docker_ignored(rel_path: str, rules: list[tuple[bool, str]]) -> bool:
    """Evaluate Docker .dockerignore rules top-to-bottom for a POSIX relative path."""
    norm = rel_path.replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    cleaned = PurePosixPath(norm).as_posix()
    ignored = False
    for negated, pattern in rules:
        if _pattern_to_regex(pattern).match(cleaned):
            ignored = not negated
    return ignored


class TestSec03BuildHygiene(unittest.TestCase):
    def test_dockerignore_excludes_sensitive_and_non_runtime_paths(self) -> None:
        dockerignore = REPO_ROOT / ".dockerignore"
        self.assertTrue(dockerignore.is_file(), ".dockerignore must exist")
        rules = _parse_dockerignore(dockerignore)

        must_exclude = [
            ".env",
            ".env.local",
            ".env.production",
            "ecotrace/.env",
            "ecotrace/.env.production",
            ".coverage",
            "ecotrace/.coverage",
            ".coverage.worker1",
            "ecotrace/.coverage.worker1",
            "htmlcov/index.html",
            "ecotrace.db",
            "data/ecotrace.db",
            "ecotrace.db-wal",
            "ecotrace.db-shm",
            "ecotrace.db-journal",
            "local.sqlite",
            "nested/dev.sqlite3",
            "phase7_review.zip",
            "phase7_final_review.zip",
            "nested/bundle.zip",
            "tests/test_sec03_build_hygiene.py",
            "tests/manual/runner.py",
            "docs/DEPLOYMENT.md",
            "docs/audits/ADOMO_CURRENT_STATE_AUDIT_2026-12-28.md",
            "ADOMO_P0_SECURITY_REMEDIATION_REPORT.md",
            "__pycache__/mod.cpython-312.pyc",
            "ecotrace/__pycache__/client.cpython-312.pyc",
            ".pytest_cache/README.md",
            ".venv/bin/python",
            ".git/HEAD",
            ".github/workflows/ci.yml",
            "secrets/private.key",
            "certs/server.pem",
        ]
        for rel_path in must_exclude:
            with self.subTest(excluded=rel_path):
                self.assertTrue(
                    _is_docker_ignored(rel_path, rules),
                    f"Expected .dockerignore to exclude {rel_path!r}",
                )

    def test_dockerignore_preserves_required_runtime_and_build_files(self) -> None:
        rules = _parse_dockerignore(REPO_ROOT / ".dockerignore")

        must_include = [
            "pyproject.toml",
            "README.md",
            "ecotrace/__init__.py",
            "ecotrace/client.py",
            "ecotrace/config.py",
            "ecotrace/transport.py",
            "ecotrace/platform/api.py",
            "ecotrace/platform/security.py",
            "ecotrace/storage/postgres.py",
            "ecotrace/storage/sqlite.py",
            "ecotrace/dashboard/app.py",
            "ecotrace/dashboard/static/dashboard.html",
            "ecotrace/dashboard/static/saas.html",
        ]
        for rel_path in must_include:
            with self.subTest(included=rel_path):
                self.assertTrue(
                    (REPO_ROOT / rel_path).is_file(),
                    f"Required runtime asset missing from repo: {rel_path}",
                )
                self.assertFalse(
                    _is_docker_ignored(rel_path, rules),
                    f"Expected .dockerignore NOT to exclude {rel_path!r}",
                )

    def test_dockerfile_copies_minimal_runtime_paths_only(self) -> None:
        dockerfile_text = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("COPY pyproject.toml README.md ./", dockerfile_text)
        self.assertIn("COPY ecotrace ./ecotrace", dockerfile_text)
        self.assertNotIn("COPY . ", dockerfile_text)
        self.assertNotIn("COPY . ./", dockerfile_text)

    def test_git_index_tracks_no_env_coverage_or_sqlite_files(self) -> None:
        if not (REPO_ROOT / ".git").exists():
            self.skipTest(".git metadata unavailable")
        proc = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=REPO_ROOT,
            check=True,
            capture_output=True,
        )
        tracked = [p for p in proc.stdout.decode("utf-8").split("\x00") if p]
        forbidden_suffixes = (".db", ".db-wal", ".db-shm", ".db-journal", ".sqlite", ".sqlite3", ".pem", ".key")
        for rel_path in tracked:
            name = PurePosixPath(rel_path).name
            self.assertFalse(
                name == ".env" or name.startswith(".env."),
                f"Sensitive env file tracked in git: {rel_path}",
            )
            self.assertFalse(
                name == ".coverage" or name.startswith(".coverage."),
                f"Coverage artifact tracked in git: {rel_path}",
            )
            self.assertFalse(
                rel_path.endswith(forbidden_suffixes),
                f"Database/key artifact tracked in git: {rel_path}",
            )

    def test_ci_workflow_pins_actions_and_enforces_blocking_trivy_scan(self) -> None:
        ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
        self.assertTrue(ci_path.is_file(), ".github/workflows/ci.yml must exist")
        raw = ci_path.read_text(encoding="utf-8")

        uses_refs = re.findall(r"^\s*-?\s*uses:\s*([^\s#]+)", raw, flags=re.M)
        self.assertTrue(uses_refs, "Expected pinned GitHub Actions in ci.yml")
        for ref in uses_refs:
            with self.subTest(action=ref):
                self.assertRegex(
                    ref,
                    r"^[^@]+@[0-9a-f]{40}$",
                    f"GitHub Action must be pinned to a full 40-char commit SHA: {ref}",
                )

        # Regression guard against CI Run #13 failure (trivy-action v0.33.0 -> Trivy v0.65.0 HTTP 404).
        self.assertNotIn("f9424c10c36e288d5fa79bd3dfd1aeb2d6eae808", raw)
        self.assertNotIn("v0.65.0", raw)
        self.assertIn(
            "aquasecurity/trivy-action@ed142fd0673e97e23eac54620cfb913e5ce36c25",
            raw,
        )
        self.assertRegex(raw, r"(?m)^\s*version:\s*v0\.7[0-9]+\.[0-9]+\s*$")
        self.assertIn('exit-code: "1"', raw)
        self.assertIn("ignore-unfixed: true", raw)
        self.assertIn("vuln-type: os,library", raw)
        self.assertIn("severity: CRITICAL,HIGH", raw)
        self.assertIn("image-ref: adomo-cloud:ci", raw)


if __name__ == "__main__":
    unittest.main()
