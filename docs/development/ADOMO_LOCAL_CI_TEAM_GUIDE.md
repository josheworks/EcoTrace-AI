# ADOMO CORE — Contributor & Team Guide: Repeatable Local CI V1

This guide documents the official local validation procedure for ADOMO CORE using [scripts/ci/local_ci.sh](file:///home/joe/Projects/EcoTrace-AI/scripts/ci/local_ci.sh).

> **Important Distinction:** Local CI is **NOT** GitHub-hosted CI. A passing run of `./scripts/ci/local_ci.sh` verifies parity with all eight checks in [.github/workflows/ci.yml](file:///home/joe/Projects/EcoTrace-AI/.github/workflows/ci.yml) on your local workstation (Linux Mint), but does not replace, bypass, or update remote GitHub Actions run status.

---

## 1. Purpose of Local CI

- Give contributors a **single, repeatable command** (`./scripts/ci/local_ci.sh`) that mirrors all eight stages (A–H) of ADOMO CORE's CI workflow without needing remote runner availability.
- Validate Python compilation, frontend JavaScript syntax, security regressions, the full offline test suite, live PostgreSQL 16 integration, Docker image build/hygiene/readiness, `pip-audit`, and Trivy container vulnerability scanning locally in isolation.
- Generate a reproducible audit artifact at [docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md](file:///home/joe/Projects/EcoTrace-AI/docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md) containing timestamps, branch, HEAD SHA, tooling versions, stage durations, pass/fail/not-run outcomes, metrics, and failure log excerpts.

---

## 2. Prerequisites & Environment Requirements

Before running `./scripts/ci/local_ci.sh`, ensure your environment provides:

| Requirement | Script Usage | Verified Host Baseline | Notes |
|---|---|---|---|
| **Project virtualenv (`.venv/`)** | `.venv/bin/python`, `.venv/bin/pytest` | `Python 3.12.3` | **Mandatory.** Missing `.venv/bin/python` or `.venv/bin/pytest` exits with code `2`. |
| **`git`** | Captures branch & `HEAD` SHA | Installed in `PATH` | **Mandatory.** Missing `git` exits with code `2`. |
| **`.venv/bin/pip-audit`** | Stage G (`pip-audit --desc`) | Installed in `.venv` | Stage G fails (exit `127`) if missing; the script never auto-installs or auto-upgrades packages. |
| **Node.js (`node`)** | Stage B (`node --check`) | `v18.19.1` | Used for vanilla JS and ESM (`--input-type=module`) syntax checks. |
| **Docker Engine & CLI (`docker`)** | Stages E, F, H | `Docker version 29.10.2, build 57d3ebd` | User must have permission to access `/var/run/docker.sock`. |
| **`curl`** | Stage F health & readiness probes | Installed in `PATH` | Used against `http://127.0.0.1:<port>/api/v1/ready` and `/api/v1/health`. |
| **Container images** | `postgres:16-alpine`, `aquasec/trivy:latest`, `python:3.12-slim` (via [Dockerfile](file:///home/joe/Projects/EcoTrace-AI/Dockerfile)) | `postgres (PostgreSQL) 16.16` | Pulled/cached locally by Docker when executing Stages E, F, and H. |

---

## 3. Setup & Execution Commands

Run from the repository root (`~/Projects/EcoTrace-AI`), or invoke via its full path from any directory (the script resolves `REPO_ROOT` from `BASH_SOURCE[0]` and changes directory cleanly):

```bash
cd ~/Projects/EcoTrace-AI

# View CLI usage, stages, flags, and exit codes
./scripts/ci/local_ci.sh --help

# Run the full 8-stage default local CI pipeline (required before PR / review sign-off)
./scripts/ci/local_ci.sh
```

### Partial / Fast-Iteration Variants

Only use skip flags for rapid local iteration during development:

```bash
# Skip Stage F (Docker build/smoke) and Stage H (Trivy image scan)
./scripts/ci/local_ci.sh --skip-docker

# Run Stages A–G, skip only Stage H (Trivy image scan)
./scripts/ci/local_ci.sh --skip-trivy
```

---

## 4. Supported CLI Flags & Exit Codes

| Flag | Behavior |
|---|---|
| *(none)* | Runs all eight stages **A through H** sequentially. |
| `-h`, `--help` | Displays usage help, stage overview, options, and exit codes, then exits `0`. |
| `--skip-docker` | Skips **Stage F** (`Docker build and smoke test`) and **Stage H** (`Trivy image scan`, because no container image was built). Marks both **F** and **H** as `NOT RUN`. |
| `--skip-trivy` | Skips **Stage H** (`Trivy image scan`) only. Marks **H** as `NOT RUN`. |
| *Unknown option* | Prints `ERROR: Unknown option: <flag>` and usage to `stderr`, then exits `2`. |

### Exit Codes

- `0`: All executed stages passed (`Overall Outcome: PASS`, or `PASS_WITH_SKIPS` if explicit skip flags left any stage `NOT RUN`).
- `1`: One or more required executed stages failed (`FAIL`). After an individual stage fails, `local_ci.sh` continues executing remaining independent stages so all failures are surfaced in one run.
- `2`: Invalid CLI flag or missing critical prerequisite (`.venv/bin/python`, `.venv/bin/pytest`, or `git`).

---

## 5. Pipeline Stages (A–H)

| Stage | Check | What It Executes | Verified Baseline (`HEAD` `19f076409e3375195f7abad8745cd0be4951f0c6`) |
|---|---|---|---|
| **A** | **Python compilation** | `.venv/bin/python` runs `py_compile.compile(..., doraise=True)` across every `*.py` file under `ecotrace/` and `tests/`. | `PASS` (`1s`) — Compiled `161` files |
| **B** | **JavaScript syntax** | Runs `node --check` (or `node --input-type=module --check` when `import`/`export` ESM statements appear) across `<script>` blocks in `ecotrace/dashboard/static/saas.html`, `ecotrace/dashboard/static/dashboard.html`, and all `website-prototype/js/*.js` files. | `PASS` (`0s`) — `saas.html[0]`, `dashboard.html[1]`, `website-prototype/js/main.js` |
| **C** | **Security regression tests** | Runs `env -u ECOTRACE_DATABASE_URL -u ADOMO_DATABASE_URL -u ECOTRACE_RUN_REAL_TESTS -u ADOMO_RUN_REAL_TESTS .venv/bin/pytest` with `-rs -q` over the 8 CI security test files (`test_p0_security_remediation.py`, `test_p0_sec01_sec02_remediation.py`, `test_p1_remediation.py`, `test_p1_sec04_sec05_sec06_remediation.py`, `test_sec03_build_hygiene.py`, `test_sec07_frontend_and_auth.py`, `test_security_policy_enforcement.py`, `test_phase11b_security_remediation.py`). | `PASS` (`25s`) — `62 passed, 2 skipped` *(the 2 live-PG tests run in Stage E)* |
| **D** | **Full offline pytest** | Runs `env -u ECOTRACE_DATABASE_URL -u ADOMO_DATABASE_URL -u ECOTRACE_RUN_REAL_TESTS -u ADOMO_RUN_REAL_TESTS .venv/bin/pytest -rs -q` across the offline repository suite. | `PASS` (`94s`) — `384 passed, 21 skipped` |
| **E** | **PostgreSQL 16 integration** | Launches disposable `postgres:16-alpine` (`adomo-local-ci-pg16-$$`) bound strictly to `127.0.0.1:<ephemeral>:5432`, waits up to 30s for `pg_isready`, runs 5 PostgreSQL suites (`test_postgres_dsn.py`, `test_postgres_live.py`, `test_p0_sec01_sec02_remediation.py`, `test_security_policy_enforcement.py`, `test_phase8_hardening.py`) against `ECOTRACE_DATABASE_URL=postgresql://adomo_ci:adomo_ci_password@127.0.0.1:<ephemeral>/adomo_ci_db`, and removes the container. | `PASS` (`31s`) — `77 passed` (`PostgreSQL 16.16`) |
| **F** | **Docker build and smoke test** | Builds `adomo-cloud:local-ci-$$` (`docker build --no-cache`), verifies `/app` contains zero `.env*`, `.coverage*`, `*.db`, `*.sqlite*`, `*.zip`, `*.pem`, or `*.key` files, starts a container on `127.0.0.1:<ephemeral>:8000` (`ECOTRACE_MODE=self_hosted`, `ECOTRACE_STORAGE_BACKEND=sqlite`, `ECOTRACE_DB_PATH=/tmp/ci_smoke.db`), verifies HTTP `200` on `/api/v1/ready` and `/api/v1/health`, and removes the smoke container. | `PASS` (`37s`) — Container smoke check passed after `3s` |
| **G** | **`pip-audit`** | Runs `.venv/bin/pip-audit --desc` on `.venv` installed packages. | `PASS` (`1s`) — `0 known vulnerabilities` |
| **H** | **Trivy image scan** | Runs `aquasec/trivy:latest image --exit-code 1 --ignore-unfixed --vuln-type os,library --severity CRITICAL,HIGH adomo-cloud:local-ci-$$`, then removes `adomo-cloud:local-ci-$$`. Skipped (`NOT RUN`) if `--skip-trivy`, `--skip-docker`, or Stage F failed. | `PASS` (`62s`) — `0` `CRITICAL`/`HIGH` fixed vulnerabilities |

---

## 6. Interpreting Results (`PASS`, `FAIL`, `NOT RUN`)

- **`PASS`**: The stage executed cleanly and returned exit code `0`.
- **`FAIL`**: The stage executed and returned a nonzero exit code. The generated report records the exit code, command, duration, and the last 60 lines of captured output under `## Failure Logs & References`. The script returns overall exit code `1`.
- **`NOT RUN`**: The stage did not execute—either because you passed `--skip-docker` or `--skip-trivy`, or because Stage H depends on Stage F building the image and Stage F failed.
  - **Rule:** Never report or interpret `NOT RUN` as `PASS`. Any run with `NOT RUN` stages produces `Overall Outcome: PASS_WITH_SKIPS` (or `FAIL` if another stage failed) and does not provide full 8-stage validation.

---

## 7. Report Location

Every run overwrites:

- [docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md](file:///home/joe/Projects/EcoTrace-AI/docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md)

The report captures:
- Local timestamp with timezone and UTC timestamp
- Git branch and exact `HEAD` SHA
- Invocation flags (`none (full 8-stage default run)` or active skip flags)
- `Overall Outcome` (`PASS`, `PASS_WITH_SKIPS`, or `FAIL`) and per-status counts
- Total execution duration
- Tool versions (`Python`, `Node.js`, `Docker`, `PostgreSQL`)
- Stage table (`Stage`, `Check`, `Result`, `Exit Code`, `Duration`, `Test / Scan Summary`, `Command`)
- Failure log excerpts (last 60 lines for any `FAIL` stage)
- Explicit notice that local CI is **not** GitHub-hosted CI

---

## 8. Troubleshooting Common Failures

| Symptom | Likely Cause | Resolution |
|---|---|---|
| `ERROR: Existing project virtualenv Python/pytest not found at .../.venv/bin` (exit `2`) | `.venv` has not been created or `pytest` is missing inside `.venv`. | Create/activate the project `.venv` and ensure project + `[dev]` / `[postgres]` dependencies are installed, without touching `.env` or unrelated system packages. |
| Stage B fails with `ERROR: node is not installed in PATH` or `SyntaxError` | Missing Node.js or invalid JS/ESM syntax in `saas.html`, `dashboard.html`, or `website-prototype/js/*.js`. | Install/load Node.js (`v18+`) in `PATH`, or fix the reported script line in the frontend file. |
| Stage E/F/H fails with Docker daemon or socket permission denied | Docker service is stopped or current user cannot access `/var/run/docker.sock`. | Start Docker (`sudo systemctl start docker`) and verify user membership in the `docker` group. |
| Stage E `Disposable PostgreSQL container failed readiness check` | Image pull blocked or container failed to start within 30s. | Check `docker pull postgres:16-alpine` connectivity and review container logs printed in the Stage E output. |
| Stage F `/app` hygiene failure (`sensitive or non-runtime artifacts leaked`) | A `.env*`, `.db`, `.sqlite*`, `.zip`, `.pem`, `.key`, or `.coverage*` file is not excluded by `.dockerignore` or was copied into the build context. | Check `.dockerignore` and remove/exclude accidental artifacts before rebuilding. |
| Stage G fails with `pip-audit is missing` (exit `127`) or reports a CVE | `pip-audit` is not installed in `.venv`, or an installed package has a known vulnerability. | Verify `.venv/bin/pip-audit` exists; review reported CVE and coordinate approved dependency remediation before shipping. |
| Stage H reports `CRITICAL`/`HIGH` fixed vulnerabilities | Base Debian image or Python package inside container has a fixable CVE. | Check whether an upstream image rebuild (`--no-cache`) or approved dependency update resolves the finding; do not suppress Trivy severity gates. |

---

## 9. Docker & PostgreSQL Container Cleanup Behavior

`local_ci.sh` is designed to leave zero leftover containers, images, or temporary directories:

1. **Isolation on `127.0.0.1`**: Both the disposable PostgreSQL 16 container (`adomo-local-ci-pg16-$$`) and the Docker smoke container publish ports **strictly on `127.0.0.1`** using an ephemeral host port picked via Python `socket.bind(('127.0.0.1', 0))`.
2. **Inline Stage Cleanup**:
   - Stage E runs `docker rm -f "$PG_CID"` immediately after PostgreSQL integration tests finish (and on readiness timeout).
   - Stage F runs `docker rm -f "$SMOKE_CID"` immediately after `/api/v1/ready` and `/api/v1/health` return `200` (and on smoke failure).
   - The script removes temporary image `adomo-cloud:local-ci-$$` explicitly after Stage H finishes.
3. **`EXIT INT TERM` Trap**: A shell `trap cleanup EXIT INT TERM` guarantees that even if a stage fails or the run is interrupted with `Ctrl+C`, any active `$SMOKE_CID`, `$PG_CID`, built `$IMAGE_TAG`, and temporary directory (`/tmp/adomo-local-ci.XXXXXX`) are force-removed on exit.

To double-check cleanup at any time:

```bash
docker ps -a --filter "name=adomo-local-ci"
docker images --filter "reference=adomo-cloud:local-ci*"
```

---

## 10. Security Precautions & Prohibited Operations

- **Never point tests at production Neon:** At startup and in Stages C/D, `local_ci.sh` explicitly `unset`s `ECOTRACE_DATABASE_URL`, `ADOMO_DATABASE_URL`, `ECOTRACE_RUN_REAL_TESTS`, and `ADOMO_RUN_REAL_TESTS`. Do not override or hardcode production credentials in test commands.
- **Never commit or expose secrets:** Keep `.env` files, API tokens, and database URLs out of Git commits, shell transcripts, and documentation; Stage F explicitly fails if `.env*`, `.pem`, `.key`, or database files leak into `/app`.
- **Never weaken CI gates:** Do not bypass security tests, edit `.github/workflows/ci.yml` to add `continue-on-error` on `pip-audit` or Trivy, or auto-upgrade packages silently to mask failures.
- **Do not run destructive Git or database commands during validation:** Preserve all worktrees, never push/merge to `main` without review, and never cancel/rerun tracked release workflow runs or run schema/data commands against production Neon from a local test session.

---

## 11. Contributor Pre-Review Checklist

Complete every item below before requesting code review or preparing a PR:

- [ ] **Check the current branch:** Confirm you are on your intended feature/fix branch (`git branch --show-current`) and record `git rev-parse HEAD`.
- [ ] **Inspect `git status`:** Verify all modified and untracked files belong to your task and no unintended artifacts, `.env` files, or `.db`/`.zip` files exist (`git status -sb`).
- [ ] **Run local CI:** Execute `./scripts/ci/local_ci.sh` (all 8 stages A–H, without `--skip-docker` or `--skip-trivy`).
- [ ] **Review the generated report:** Open [docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md](file:///home/joe/Projects/EcoTrace-AI/docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md) and confirm `Overall Outcome: PASS (PASS=8, FAIL=0, NOT RUN=0)` matches your current `HEAD` SHA.
- [ ] **Fix failures before requesting review:** If any stage reports `FAIL`, resolve the root cause and re-run `./scripts/ci/local_ci.sh` cleanly from start to finish.
- [ ] **Never interpret skipped stages as passing:** Treat any stage marked `NOT RUN` as unverified; run the full pipeline cleanly before requesting final sign-off.
- [ ] **Report results with the commit SHA:** In your handoff or PR description, include the exact branch name, exact `HEAD` commit SHA, each stage's `PASS` / `FAIL` / `NOT RUN` result, and note clearly that results are from local CI (not GitHub-hosted CI).

---

## 12. Guidance for Tamil (DX Changes & Pull Requests)

Before submitting any Developer Experience (DX), CLI, SDK onboarding, script, or documentation-tooling change—or opening a pull request—use this workflow as the standard local gate:

1. **Iterate quickly while building:** When working solely on Python/JS/DX code, you may run `./scripts/ci/local_ci.sh --skip-docker --skip-trivy` between edits for fast feedback across Stages A–E and G. Never treat those skipped Stages F and H as verified.
2. **Run the full 8-stage check before opening a PR:** Once your changes settle, run `./scripts/ci/local_ci.sh` with **no skip flags** and ensure it exits `0` (`PASS=8, FAIL=0, NOT RUN=0`). This catches Docker packaging/`.dockerignore` regressions (Stage F), container readiness issues, dependency CVEs (Stage G), and container image CVEs (Stage H) before anything reaches GitHub or Render.
3. **Attach exact evidence in the PR:** Copy the `HEAD` commit SHA and stage summary from [docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md](file:///home/joe/Projects/EcoTrace-AI/docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md) into the PR notes so reviewers can see every stage (`A`–`H`) verified locally alongside commit provenance.
