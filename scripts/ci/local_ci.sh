#!/usr/bin/env bash
set -Eeuo pipefail

# ADOMO CORE — Repeatable Local CI Runner (mirrors .github/workflows/ci.yml)
# Strictly uses local tools, disposable containers, and offline/isolated targets.
# Never contacts production Neon or modifies Git/GitHub state.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd -P)"
cd "$REPO_ROOT"

# Scrub sensitive or external-target env vars inherited from caller shell
unset ECOTRACE_DATABASE_URL ADOMO_DATABASE_URL ECOTRACE_RUN_REAL_TESTS ADOMO_RUN_REAL_TESTS

VENV_DIR="${REPO_ROOT}/.venv"
VENV_PYTHON="${VENV_DIR}/bin/python"
VENV_PYTEST="${VENV_DIR}/bin/pytest"
VENV_PIP_AUDIT="${VENV_DIR}/bin/pip-audit"
REPORT_PATH="${REPO_ROOT}/docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md"

SKIP_DOCKER=0
SKIP_TRIVY=0

usage() {
  cat <<'EOF'
Usage: ./scripts/ci/local_ci.sh [OPTIONS]

Run the ADOMO CORE local CI pipeline mirroring .github/workflows/ci.yml:
  A. Python bytecode compilation (ecotrace/ and tests/)
  B. Frontend JavaScript syntax checks (saas.html, dashboard.html, website-prototype/js/*.js)
  C. Security regression test suite (8 test modules)
  D. Full offline pytest suite (production/external provider tests excluded)
  E. PostgreSQL 16 integration tests (disposable local postgres:16-alpine on 127.0.0.1)
  F. Docker image build, hygiene check, and readiness smoke test
  G. pip-audit dependency vulnerability scan (using existing .venv pip-audit)
  H. Trivy container image vulnerability scan (CRITICAL, HIGH)

Options:
  --skip-docker   Skip Stage F (Docker build/smoke) and Stage H (Trivy image scan); marks both NOT RUN
  --skip-trivy    Skip Stage H (Trivy image scan); marks H NOT RUN
  -h, --help      Show this help message and exit

Exit Codes:
  0  All executed checks passed (note: skipped checks via flags are marked NOT RUN)
  1  One or more required checks failed
  2  Invalid CLI usage or missing critical prerequisite (.venv Python)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-docker)
      SKIP_DOCKER=1
      shift
      ;;
    --skip-trivy)
      SKIP_TRIVY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "ERROR: Unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Critical prerequisites before starting
if [[ ! -x "$VENV_PYTHON" || ! -x "$VENV_PYTEST" ]]; then
  echo "ERROR: Existing project virtualenv Python/pytest not found at ${VENV_DIR}/bin" >&2
  exit 2
fi

if ! command -v git >/dev/null 2>&1; then
  echo "ERROR: git is required" >&2
  exit 2
fi

WORK_TMP="$(mktemp -d "${TMPDIR:-/tmp}/adomo-local-ci.XXXXXX")"
PG_CID=""
SMOKE_CID=""
IMAGE_TAG="adomo-cloud:local-ci-$$"
IMAGE_BUILT=0

cleanup() {
  local rc=$?
  set +e
  if [[ -n "$SMOKE_CID" ]]; then
    docker rm -f "$SMOKE_CID" >/dev/null 2>&1 || true
  fi
  if [[ -n "$PG_CID" ]]; then
    docker rm -f "$PG_CID" >/dev/null 2>&1 || true
  fi
  if [[ "$IMAGE_BUILT" -eq 1 ]]; then
    docker rmi -f "$IMAGE_TAG" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_TMP" >/dev/null 2>&1 || true
  exit "$rc"
}
trap cleanup EXIT INT TERM

pick_free_port() {
  "$VENV_PYTHON" -c "import socket; s=socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1]); s.close()"
}

PIPELINE_START_EPOCH=$(date +%s)
RUN_TS_LOCAL="$(date +"%Y-%m-%d %H:%M:%S %Z (%:z)")"
RUN_TS_UTC="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
GIT_BRANCH="$(git rev-parse --abbrev-ref HEAD)"
GIT_HEAD="$(git rev-parse HEAD)"

PYTHON_VER="$("$VENV_PYTHON" --version 2>&1 || echo "unavailable")"
NODE_VER="$(node --version 2>&1 || echo "not installed")"
DOCKER_VER="$(docker --version 2>&1 || echo "not installed")"
PG_VER="not run"

# Stage tracking arrays
declare -a STAGE_IDS=("A" "B" "C" "D" "E" "F" "G" "H")
declare -A STAGE_NAME=(
  [A]="Python compilation"
  [B]="JavaScript syntax"
  [C]="Security regression tests"
  [D]="Full offline pytest"
  [E]="PostgreSQL 16 integration"
  [F]="Docker build and smoke test"
  [G]="pip-audit"
  [H]="Trivy image scan"
)
declare -A STAGE_CMD
declare -A STAGE_RESULT
declare -A STAGE_EXIT
declare -A STAGE_START
declare -A STAGE_DURATION
declare -A STAGE_DETAILS
declare -A STAGE_LOG

ANY_FAILED=0

record_not_run() {
  local id="$1"
  local cmd="$2"
  local reason="$3"
  STAGE_CMD[$id]="$cmd"
  STAGE_RESULT[$id]="NOT RUN"
  STAGE_EXIT[$id]="-"
  STAGE_START[$id]="-"
  STAGE_DURATION[$id]="0s"
  STAGE_DETAILS[$id]="$reason"
  STAGE_LOG[$id]=""
}

run_stage() {
  local id="$1"
  local cmd_label="$2"
  local fn_name="$3"
  local log_file="${WORK_TMP}/stage_${id}.log"

  STAGE_CMD[$id]="$cmd_label"
  STAGE_START[$id]="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
  STAGE_LOG[$id]="$log_file"
  local t0
  t0=$(date +%s)

  echo ""
  echo "========================================================================"
  echo "[Stage ${id}] ${STAGE_NAME[$id]} (started ${STAGE_START[$id]})"
  echo "Command: ${cmd_label}"
  echo "========================================================================"

  set +e
  "$fn_name" >"$log_file" 2>&1
  local rc=$?
  set -e

  local t1 dur
  t1=$(date +%s)
  dur=$((t1 - t0))
  STAGE_EXIT[$id]="$rc"
  STAGE_DURATION[$id]="${dur}s"

  cat "$log_file"

  if [[ "$rc" -eq 0 ]]; then
    STAGE_RESULT[$id]="PASS"
    echo "[Stage ${id}] PASS (${dur}s)"
  else
    STAGE_RESULT[$id]="FAIL"
    ANY_FAILED=1
    echo "[Stage ${id}] FAIL (exit ${rc}, ${dur}s)"
  fi
}

# -----------------------------------------------------------------------------
# Stage Implementations
# -----------------------------------------------------------------------------

stage_a_py_compile() {
  "$VENV_PYTHON" - <<'PY'
import pathlib, py_compile
files = sorted(list(pathlib.Path("ecotrace").rglob("*.py")) + list(pathlib.Path("tests").rglob("*.py")))
for p in files:
    py_compile.compile(str(p), doraise=True)
print(f"PY_COMPILE_OK: {len(files)} files")
PY
}

stage_b_js_syntax() {
  if ! command -v node >/dev/null 2>&1; then
    echo "ERROR: node is not installed in PATH"
    return 127
  fi
  "$VENV_PYTHON" - <<'PY'
import re, subprocess, tempfile
from pathlib import Path

def check_js(js_text: str, label: str) -> None:
    is_esm = bool(re.search(r"^\s*(import|export)\b", js_text, flags=re.M))
    if is_esm:
        proc = subprocess.run(["node", "--input-type=module", "--check"], input=js_text, capture_output=True, text=True)
    else:
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as tf:
            tf.write(js_text)
            js_path = tf.name
        try:
            proc = subprocess.run(["node", "--check", js_path], capture_output=True, text=True)
        finally:
            Path(js_path).unlink(missing_ok=True)
    assert proc.returncode == 0, f"{label}: {proc.stderr}"

checked = []
for html_rel in ("ecotrace/dashboard/static/saas.html", "ecotrace/dashboard/static/dashboard.html"):
    path = Path(html_rel)
    if not path.exists():
        continue
    scripts = re.findall(r"<script[^>]*>(.*?)</script>", path.read_text(encoding="utf-8"), flags=re.S | re.I)
    for idx, body in enumerate(scripts):
        if body.strip():
            check_js(body, f"{html_rel} script[{idx}]")
            checked.append(f"{html_rel}[{idx}]")

proto_dir = Path("website-prototype/js")
if proto_dir.is_dir():
    for js_file in sorted(proto_dir.glob("*.js")):
        check_js(js_file.read_text(encoding="utf-8"), str(js_file))
        checked.append(str(js_file))

print("FRONTEND_JS_SYNTAX_OK:", checked)
PY
}

stage_c_security_tests() {
  env -u ECOTRACE_DATABASE_URL -u ADOMO_DATABASE_URL -u ECOTRACE_RUN_REAL_TESTS -u ADOMO_RUN_REAL_TESTS \
    "$VENV_PYTEST" \
      tests/test_p0_security_remediation.py \
      tests/test_p0_sec01_sec02_remediation.py \
      tests/test_p1_remediation.py \
      tests/test_p1_sec04_sec05_sec06_remediation.py \
      tests/test_sec03_build_hygiene.py \
      tests/test_sec07_frontend_and_auth.py \
      tests/test_security_policy_enforcement.py \
      tests/test_phase11b_security_remediation.py \
      -rs -q
}

stage_d_offline_pytest() {
  env -u ECOTRACE_DATABASE_URL -u ADOMO_DATABASE_URL -u ECOTRACE_RUN_REAL_TESTS -u ADOMO_RUN_REAL_TESTS \
    "$VENV_PYTEST" -rs -q
}

stage_e_postgres_integration() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is required for disposable PostgreSQL 16 integration tests"
    return 127
  fi
  local pg_port
  pg_port="$(pick_free_port)" || return $?
  local cname="adomo-local-ci-pg16-$$"
  PG_CID="$(docker run -d --name "$cname" \
    -p "127.0.0.1:${pg_port}:5432" \
    -e POSTGRES_USER=adomo_ci \
    -e POSTGRES_PASSWORD=adomo_ci_password \
    -e POSTGRES_DB=adomo_ci_db \
    postgres:16-alpine)" || return $?

  local ready=0
  for _ in $(seq 1 30); do
    if docker exec "$PG_CID" pg_isready -U adomo_ci -d adomo_ci_db >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 1
  done
  if [[ "$ready" -ne 1 ]]; then
    echo "ERROR: Disposable PostgreSQL container failed readiness check"
    docker logs "$PG_CID" || true
    docker rm -f "$PG_CID" >/dev/null 2>&1 || true
    PG_CID=""
    return 1
  fi

  PG_VER="$(docker exec "$PG_CID" postgres --version 2>&1 || echo "postgres:16-alpine")"
  echo "Disposable PostgreSQL ready on 127.0.0.1:${pg_port} (${PG_VER})"

  local rc=0
  if ECOTRACE_DATABASE_URL="postgresql://adomo_ci:adomo_ci_password@127.0.0.1:${pg_port}/adomo_ci_db" \
    "$VENV_PYTEST" \
      tests/test_postgres_dsn.py \
      tests/test_postgres_live.py \
      tests/test_p0_sec01_sec02_remediation.py \
      tests/test_security_policy_enforcement.py \
      tests/test_phase8_hardening.py \
      -rs -q; then
    rc=0
  else
    rc=$?
  fi

  docker rm -f "$PG_CID" >/dev/null 2>&1 || true
  PG_CID=""
  return "$rc"
}

stage_f_docker_build_smoke() {
  if ! command -v docker >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
    echo "ERROR: docker and curl are required for Docker build & smoke test"
    return 127
  fi
  docker build --no-cache -t "$IMAGE_TAG" . || return $?
  IMAGE_BUILT=1

  docker run --rm "$IMAGE_TAG" python - <<'PY' || return $?
import pathlib, sys
bad = [
    str(p) for p in pathlib.Path("/app").rglob("*")
    if p.name.startswith((".env", ".coverage"))
    or p.suffix in (".db", ".sqlite", ".sqlite3", ".zip", ".pem", ".key")
]
if bad:
    print("ERROR: sensitive or non-runtime artifacts leaked into container image:", bad)
    sys.exit(1)
print("Image hygiene OK: zero .env/.coverage/db/zip/key files present")
PY

  local smoke_port
  smoke_port="$(pick_free_port)" || return $?
  SMOKE_CID="$(docker run -d -p "127.0.0.1:${smoke_port}:8000" \
    -e ECOTRACE_MODE=self_hosted \
    -e ECOTRACE_STORAGE_BACKEND=sqlite \
    -e ECOTRACE_DB_PATH=/tmp/ci_smoke.db \
    "$IMAGE_TAG")" || return $?

  local ok=0
  local i
  for i in $(seq 1 30); do
    if curl -fsS "http://127.0.0.1:${smoke_port}/api/v1/ready" >"${WORK_TMP}/ready.json" 2>/dev/null \
      && curl -fsS "http://127.0.0.1:${smoke_port}/api/v1/health" >"${WORK_TMP}/health.json" 2>/dev/null; then
      ok=1
      echo "Container smoke check passed after ${i}s (port ${smoke_port})"
      cat "${WORK_TMP}/ready.json"; echo ""
      cat "${WORK_TMP}/health.json"; echo ""
      break
    fi
    sleep 1
  done

  if [[ "$ok" -ne 1 ]]; then
    echo "ERROR: Container smoke test failed to respond 200 on /api/v1/ready and /api/v1/health"
    docker logs "$SMOKE_CID" || true
    docker rm -f "$SMOKE_CID" >/dev/null 2>&1 || true
    SMOKE_CID=""
    return 1
  fi

  docker rm -f "$SMOKE_CID" >/dev/null 2>&1 || true
  SMOKE_CID=""
  return 0
}

stage_g_pip_audit() {
  if [[ ! -x "$VENV_PIP_AUDIT" ]]; then
    echo "ERROR: pip-audit is missing at ${VENV_PIP_AUDIT} (automatic installation is disabled)"
    return 127
  fi
  "$VENV_PIP_AUDIT" --desc
}

stage_h_trivy() {
  if ! command -v docker >/dev/null 2>&1; then
    echo "ERROR: docker is required to run Trivy container image scan"
    return 127
  fi
  if [[ "$IMAGE_BUILT" -ne 1 ]]; then
    echo "ERROR: Container image ${IMAGE_TAG} was not built"
    return 1
  fi
  docker run --rm -v /var/run/docker.sock:/var/run/docker.sock \
    aquasec/trivy:latest image \
    --exit-code 1 \
    --ignore-unfixed \
    --vuln-type os,library \
    --severity CRITICAL,HIGH \
    "$IMAGE_TAG"
}

# -----------------------------------------------------------------------------
# Execute Stages Sequentially
# -----------------------------------------------------------------------------

run_stage "A" "${VENV_PYTHON} py_compile (ecotrace/ and tests/)" stage_a_py_compile
run_stage "B" "node --check (saas.html, dashboard.html, website-prototype/js/*.js)" stage_b_js_syntax
run_stage "C" "${VENV_PYTEST} <8 security test modules> -rs -q" stage_c_security_tests
run_stage "D" "env -u ECOTRACE_DATABASE_URL -u ECOTRACE_RUN_REAL_TESTS ${VENV_PYTEST} -rs -q" stage_d_offline_pytest
run_stage "E" "disposable postgres:16-alpine (127.0.0.1:<ephemeral>:5432) + 5 PG test suites" stage_e_postgres_integration

if [[ "$SKIP_DOCKER" -eq 1 ]]; then
  record_not_run "F" "docker build --no-cache + hygiene + /api/v1/ready smoke test" "Skipped via --skip-docker"
else
  run_stage "F" "docker build --no-cache + /app hygiene + /api/v1/ready & /api/v1/health smoke" stage_f_docker_build_smoke
fi

run_stage "G" "${VENV_PIP_AUDIT} --desc" stage_g_pip_audit

if [[ "$SKIP_TRIVY" -eq 1 ]]; then
  record_not_run "H" "aquasec/trivy:latest image --exit-code 1 --ignore-unfixed --severity CRITICAL,HIGH" "Skipped via --skip-trivy"
elif [[ "$SKIP_DOCKER" -eq 1 ]]; then
  record_not_run "H" "aquasec/trivy:latest image --exit-code 1 --ignore-unfixed --severity CRITICAL,HIGH" "Skipped because --skip-docker omitted image build"
elif [[ "${STAGE_RESULT[F]}" != "PASS" ]]; then
  record_not_run "H" "aquasec/trivy:latest image --exit-code 1 --ignore-unfixed --severity CRITICAL,HIGH" "Not run because Stage F Docker build failed"
else
  run_stage "H" "aquasec/trivy:latest image --exit-code 1 --ignore-unfixed --severity CRITICAL,HIGH" stage_h_trivy
fi

# Clean up built Docker image explicitly after Stage H
if [[ "$IMAGE_BUILT" -eq 1 ]]; then
  docker rmi -f "$IMAGE_TAG" >/dev/null 2>&1 || true
  IMAGE_BUILT=0
fi

# Extract summary details from logs
for id in "${STAGE_IDS[@]}"; do
  if [[ "${STAGE_RESULT[$id]}" == "NOT RUN" ]]; then
    continue
  fi
  lf="${STAGE_LOG[$id]}"
  case "$id" in
    A)
      STAGE_DETAILS[$id]="$(grep -E "PY_COMPILE_OK" "$lf" | tail -n 1 || echo "Exit ${STAGE_EXIT[$id]}")"
      ;;
    B)
      STAGE_DETAILS[$id]="$(grep -E "FRONTEND_JS_SYNTAX_OK" "$lf" | tail -n 1 || echo "Exit ${STAGE_EXIT[$id]}")"
      ;;
    C|D|E)
      STAGE_DETAILS[$id]="$(grep -E "[0-9]+ passed|[0-9]+ failed|[0-9]+ skipped|no tests ran" "$lf" | tail -n 1 || echo "Exit ${STAGE_EXIT[$id]}")"
      ;;
    F)
      STAGE_DETAILS[$id]="$(grep -E "Container smoke check passed|Image hygiene OK" "$lf" | tr '\n' '; ' | sed 's/; $//' || echo "Exit ${STAGE_EXIT[$id]}")"
      ;;
    G)
      STAGE_DETAILS[$id]="$(grep -E "No known vulnerabilities found|Found [0-9]+ known vulnerabilit|ERROR:" "$lf" | head -n 1 || echo "Exit ${STAGE_EXIT[$id]}")"
      ;;
    H)
      if [[ "${STAGE_EXIT[$id]}" -eq 0 ]]; then
        STAGE_DETAILS[$id]="0 CRITICAL/HIGH fixed vulnerabilities (debian + python-pkg)"
      else
        STAGE_DETAILS[$id]="$(grep -E "Total:|ERROR:" "$lf" | tail -n 1 || echo "Exit ${STAGE_EXIT[$id]}")"
      fi
      ;;
  esac
  if [[ -z "${STAGE_DETAILS[$id]}" ]]; then
    STAGE_DETAILS[$id]="Exit ${STAGE_EXIT[$id]}"
  fi
done

PIPELINE_END_EPOCH=$(date +%s)
TOTAL_DURATION=$((PIPELINE_END_EPOCH - PIPELINE_START_EPOCH))

# Write docs/audits/ADOMO_LOCAL_CI_LATEST_REPORT.md cleanly
mkdir -p "$(dirname "$REPORT_PATH")"

for id in "${STAGE_IDS[@]}"; do
  export "STAGE_NAME_${id}=${STAGE_NAME[$id]}"
  export "STAGE_CMD_${id}=${STAGE_CMD[$id]}"
  export "STAGE_RESULT_${id}=${STAGE_RESULT[$id]}"
  export "STAGE_EXIT_${id}=${STAGE_EXIT[$id]}"
  export "STAGE_START_${id}=${STAGE_START[$id]}"
  export "STAGE_DURATION_${id}=${STAGE_DURATION[$id]}"
  export "STAGE_DETAILS_${id}=${STAGE_DETAILS[$id]}"
  export "STAGE_LOG_${id}=${STAGE_LOG[$id]}"
done
export REPORT_PATH RUN_TS_LOCAL RUN_TS_UTC GIT_BRANCH GIT_HEAD PYTHON_VER NODE_VER DOCKER_VER PG_VER TOTAL_DURATION ANY_FAILED SKIP_DOCKER SKIP_TRIVY

"$VENV_PYTHON" - <<'PY'
import os
import re
from pathlib import Path

stage_ids = ["A", "B", "C", "D", "E", "F", "G", "H"]
report_path = Path(os.environ["REPORT_PATH"])
any_failed = int(os.environ["ANY_FAILED"])
skip_docker = os.environ.get("SKIP_DOCKER", "0") == "1"
skip_trivy = os.environ.get("SKIP_TRIVY", "0") == "1"

def read_log_text(log_path: str) -> str:
    if not log_path:
        return ""
    p = Path(log_path)
    if not p.is_file():
        return ""
    return p.read_text(encoding="utf-8", errors="replace")

def extract_metrics(sid: str, log_text: str, result: str, details: str) -> str:
    if result == "NOT RUN":
        return f"NOT RUN ({details})"
    if sid in ("C", "D", "E"):
        # Match final pytest summary line (handles both default `=== ... ===` and `-q` quiet output)
        m2 = re.findall(r"(?m)^(?:=+\s*)?(\d+\s+(?:passed|failed|skipped|errors?|deselected|xfailed|xpassed|no tests ran)[^\n=]*?)(?:\s*=+)?$", log_text)
        if m2:
            return m2[-1].strip()
        if "no tests ran" in log_text:
            return "no tests ran"
        return details or "-"
    if sid == "G":
        if "No known vulnerabilities found" in log_text:
            return "0 known vulnerabilities"
        m = re.search(r"Found\s+\d+\s+known\s+vulnerabilit(?:y|ies)[^\n]*", log_text)
        if m:
            return m.group(0).strip()
        return details or "-"
    if sid == "H":
        totals = re.findall(r"Total:\s*\d+\s*\([^)]+\)", log_text)
        if totals:
            return "; ".join(totals)
        return details or ("CRITICAL/HIGH fixed vulnerabilities: 0" if result == "PASS" else "Trivy scan failed")
    if sid == "A":
        m = re.search(r"PY_COMPILE_OK:\s*([^\n]+)", log_text)
        return f"Compiled {m.group(1).strip()}" if m else (details or "-")
    if sid == "B":
        m = re.search(r"FRONTEND_JS_SYNTAX_OK:\s*([^\n]+)", log_text)
        if m:
            return f"Syntax OK ({m.group(1).strip()})"
        return details or "-"
    if sid == "F":
        parts = []
        if "Image hygiene OK" in log_text:
            parts.append("Image hygiene OK")
        m_smoke = re.search(r"Container smoke check passed[^\n]*", log_text)
        if m_smoke:
            parts.append(m_smoke.group(0).strip())
        if parts:
            return "; ".join(parts)
        return details or ("Image hygiene & readiness smoke OK" if result == "PASS" else "Docker smoke check failed")
    return details or "-"

rows = []
failure_sections = []
counts = {"PASS": 0, "FAIL": 0, "NOT RUN": 0}

for sid in stage_ids:
    name = os.environ[f"STAGE_NAME_{sid}"]
    cmd = os.environ[f"STAGE_CMD_{sid}"]
    result = os.environ[f"STAGE_RESULT_{sid}"]
    exit_code = os.environ[f"STAGE_EXIT_{sid}"]
    start_ts = os.environ[f"STAGE_START_{sid}"]
    duration = os.environ[f"STAGE_DURATION_{sid}"]
    details = os.environ[f"STAGE_DETAILS_{sid}"]
    log_path = os.environ[f"STAGE_LOG_{sid}"]

    counts[result] = counts.get(result, 0) + 1
    log_text = read_log_text(log_path)
    metrics = extract_metrics(sid, log_text, result, details).replace("|", "\\|")
    cmd_escaped = cmd.replace("|", "\\|").replace("\n", " ")
    rows.append(
        f"| {sid} | {name} | **{result}** | {exit_code} | {duration} | {metrics} | `{cmd_escaped}` |"
    )

    if result == "FAIL":
        tail_lines = log_text.splitlines()[-60:] if log_text else ["(no log output captured)"]
        tail = "\n".join(tail_lines)
        failure_sections.append(
            f"### Stage {sid} — {name} (`FAIL`, exit `{exit_code}`)\n\n"
            f"- **Start:** `{start_ts}`\n"
            f"- **Duration:** `{duration}`\n"
            f"- **Details:** {details}\n"
            f"- **Command:** `{cmd}`\n\n"
            f"```text\n{tail}\n```\n"
        )

overall_status = "FAIL" if any_failed != 0 else ("PASS_WITH_SKIPS" if counts["NOT RUN"] > 0 else "PASS")
flags_note = []
if skip_docker:
    flags_note.append("`--skip-docker`")
if skip_trivy:
    flags_note.append("`--skip-trivy`")
flags_str = ", ".join(flags_note) if flags_note else "none (full 8-stage default run)"

lines = [
    "# ADOMO CORE — Local CI Latest Execution Report",
    "",
    f"- **Timestamp (Local):** `{os.environ['RUN_TS_LOCAL']}`",
    f"- **Timestamp (UTC):** `{os.environ['RUN_TS_UTC']}`",
    f"- **Branch:** `{os.environ['GIT_BRANCH']}`",
    f"- **HEAD SHA:** `{os.environ['GIT_HEAD']}`",
    f"- **Invocation Flags:** {flags_str}",
    f"- **Overall Outcome:** `{overall_status}` (PASS={counts['PASS']}, FAIL={counts['FAIL']}, NOT RUN={counts['NOT RUN']})",
    f"- **Total Execution Duration:** `{os.environ['TOTAL_DURATION']}s`",
    "",
    "> **Important Notice:** Local CI is **NOT** GitHub-hosted CI. A passing run of `./scripts/ci/local_ci.sh` reproduces equivalent validation checks locally on Linux Mint, and does not replace, bypass, or modify remote GitHub Actions CI status.",
    "",
    "## Host Tooling Versions",
    "",
    "| Tool | Version |",
    "|---|---|",
    f"| Python (`.venv`) | `{os.environ['PYTHON_VER']}` |",
    f"| Node.js | `{os.environ['NODE_VER']}` |",
    f"| Docker | `{os.environ['DOCKER_VER']}` |",
    f"| PostgreSQL Container Image | `{os.environ['PG_VER']}` |",
    "",
    "## Stage Results",
    "",
    "| Stage | Check | Result | Exit Code | Duration | Test / Scan Summary | Command |",
    "|---|---|---|---|---|---|---|",
    *rows,
    "",
    "## Failure Logs & References",
    "",
]

if failure_sections:
    lines.extend(failure_sections)
else:
    lines.append("No failures occurred in this run.")
    lines.append("")

lines.extend([
    "## Safety & Isolation Notes",
    "",
    "- `ECOTRACE_DATABASE_URL`, `ADOMO_DATABASE_URL`, `ECOTRACE_RUN_REAL_TESTS`, and `ADOMO_RUN_REAL_TESTS` were unset during execution so no test could target production Neon.",
    "- Stage E used an isolated disposable `postgres:16-alpine` container bound strictly to `127.0.0.1` on an ephemeral host port, removed via `EXIT` trap.",
    "- Stage F used an isolated container bound strictly to `127.0.0.1` on an ephemeral host port, and both the container and temporary image tag were removed via `EXIT` trap.",
    "- Skipped checks are recorded as `NOT RUN` and are never reported as `PASS`.",
    "",
])

report_path.write_text("\n".join(lines), encoding="utf-8")
PY

echo ""
echo "=================================================================="
echo "ADOMO Local CI Summary (branch=${GIT_BRANCH} head=${GIT_HEAD:0:12})"
echo "Total duration: ${TOTAL_DURATION}s | Report: ${REPORT_PATH}"
echo "------------------------------------------------------------------"
for id in "${STAGE_IDS[@]}"; do
  printf "Stage %s | %-28s | %-7s | %-5s | %s\n" \
    "$id" "${STAGE_NAME[$id]}" "${STAGE_RESULT[$id]}" "${STAGE_DURATION[$id]}" "${STAGE_DETAILS[$id]}"
done
echo "=================================================================="

if (( ANY_FAILED != 0 )); then
  echo "LOCAL CI RESULT: FAIL (one or more required checks failed)" >&2
  exit 1
fi

if [[ "$SKIP_DOCKER" -eq 1 || "$SKIP_TRIVY" -eq 1 ]]; then
  echo "LOCAL CI RESULT: PASS WITH EXPLICIT SKIPS (skipped stages marked NOT RUN)"
else
  echo "LOCAL CI RESULT: PASS (all 8 stages executed and passed)"
fi
exit 0
