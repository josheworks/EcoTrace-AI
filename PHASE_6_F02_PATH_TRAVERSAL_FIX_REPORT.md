# Adomo Cloud — Phase 6 F-02 Path Traversal Fix Report

**Date:** 2026-12-09  
**Repository:** `/home/ronnie/EcoTrace-AI`  
**Branch:** `main`  
**Final Status:** **`BLOCKED`** *(Code fix and regression tests implemented and statically reviewed; test execution blocked by shell runner failure `fork/exec /snap/antigravity-cli/28/bin/agy: permission denied` after server restart.)*

---

## 1. Root Cause

In [ecotrace/platform/proxy.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py):

1. `_parse_and_validate_target_url()` did not validate `parsed.path` for dot traversal segments (`.`, `..`), percent-encoded dot segments (`%2e`, `%2e%2e`, `%2E%2E`, double-encoded `%252e%252e`), or encoded path separators (`%2f`, `%2F`, `%5c`, `%5C`) before constructing `clean_path`.
2. `_matches_allowlist_rule()` matched `rule.path_prefix` via `target.path.startswith(f"{rule.path_prefix}/")` without checking for dot traversal segments. As a result, a target such as `https://api.openai.com/v1/../admin` satisfied a `https://api.openai.com/v1` allowlist entry (`"/v1/../admin/chat/completions".startswith("/v1/") == True`) while forwarding `..` to the upstream server.
3. `_parse_allowlist_entry()` also did not check configured allowlist `path_prefix` values for traversal segments or encoded separators.

---

## 2. Files Changed

| File | Change Summary |
|---|---|
| [ecotrace/platform/proxy.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L13) | Imported `unquote` from `urllib.parse`; added `_validate_safe_url_path()` ([L146–L175](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L146-L175)); wired it into `_parse_allowlist_entry()` ([L224–L225](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L224-L225)) and `_parse_and_validate_target_url()` ([L280–L282](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L280-L282)) prior to path suffixing; added defense-in-depth dot-segment rejection in `_matches_allowlist_rule()` ([L318–L320](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L318-L320)). |
| [tests/test_proxy_ssrf_security.py](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py#L555-L674) | Added `test_15_path_traversal_and_encoded_separators_rejected`, `test_16_alternate_ipv4_representations_rejected`, and `test_17_env_proxy_require_https_and_saas_http_rejected`. |
| [PHASE_6_F02_PATH_TRAVERSAL_FIX_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_F02_PATH_TRAVERSAL_FIX_REPORT.md) | Created this report. |

*(Zero unrelated files were modified; `F-01` and all other Phase 6 findings were left untouched, and all prior uncommitted files were preserved.)*

---

## 3. Exact Security Changes

1. **`_validate_safe_url_path(raw_path, *, for_allowlist=False)` ([ecotrace/platform/proxy.py (L146–L175)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L146-L175)):**
   - Rejects raw backslashes (`\`) and null bytes (`\x00`).
   - Iteratively inspects the raw path and up to 3 `urllib.parse.unquote()` decoding layers (catching single, double, and triple URL-encoding, case-insensitively):
     - Rejects `%2f`, `%5c`, and `%00` (case-insensitive) at every layer.
     - Rejects any `/` segment equal to `"."` or `".."`.
   - Performs a final normalized-separator check (`current.replace("\\", "/").split("/")`) rejecting `"."` or `".."`.
   - Raises `HTTPException(403)` for runtime upstream targets and `ConfigurationError` for allowlist configuration entries.
2. **Pre-normalization Rejection ([ecotrace/platform/proxy.py (L280–L286)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L280-L286)):**
   - `_validate_safe_url_path(raw_path)` executes **before** `.rstrip("/")` or appending `/chat/completions`, and never collapses `..` into an allowed path.
   - Legitimate provider paths (`/v1`, `/api/v1`, `/openai/v1`, `/v1/chat/completions`) remain unaffected.
3. **Defense-in-Depth Allowlist Check ([ecotrace/platform/proxy.py (L318–L326)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L318-L326)):**
   - `_matches_allowlist_rule()` explicitly rejects any target path containing `"."` or `".."` segments before checking `rule.path_prefix`.

---

## 4. Regression Tests Added

Added in [tests/test_proxy_ssrf_security.py (L555–L674)](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py#L555-L674):

1. `test_15_path_traversal_and_encoded_separators_rejected`:
   - Rejects allowlist entry `https://api.openai.com/v1/../admin` with `ConfigurationError`.
   - Asserts `403` and `0` outbound requests for `/v1/../admin`, `/v1/./admin`, `/v1/%2e%2e/admin`, `/v1/%2E%2E/admin`, `/v1/%2e/admin`, `/v1/.%2e/admin`, `/v1/%252e%252e/admin`, `/v1/..`, `/v1%2f..%2fadmin`, `/v1%2F..%2Fadmin`, `/v1/%5c../admin`, `/v1/%5C%2e%2e/admin`, and `/v1/..%5cadmin`.
   - Confirms valid `https://api.openai.com/v1/chat/completions` returns `200` and hits `https://93.184.216.34/v1/chat/completions`.
2. `test_16_alternate_ipv4_representations_rejected`:
   - Tests `2130706433`, `0177.0.0.1`, and `127.1` (with mocked `socket.getaddrinfo` resolving to `127.0.0.1`), asserting `403` and `0` outbound requests.
3. `test_17_env_proxy_require_https_and_saas_http_rejected`:
   - Exercises `DeploymentConfig.from_env()` with `ECOTRACE_PROXY_REQUIRE_HTTPS` unset (`True`), `"true"` (`True`), `"false"` in `self_hosted` (`False`), and `"false"` in `saas` (`ConfigurationError`).
   - Confirms `http://api.openai.com/v1/chat/completions` is rejected (`403`) in SaaS mode.

---

## 5. Test Results

- **Status:** **BLOCKED (Not Executed After Final Edits)**
- **Blocker Error:** After the server restart prior to this task, every `run_command` invocation in this environment failed at process launch with:
  ```text
  Command failed to run: fork/exec /snap/antigravity-cli/28/bin/agy: permission denied.
  ```
- Because no shell command could execute after the edits, **no tests have been run after the final edits**, and none are claimed as passing.

### Commands to Run Once Execution Environment Is Restored
1. Focused F-02 SSRF tests:
   ```bash
   cd /home/ronnie/EcoTrace-AI && pytest -v tests/test_proxy_ssrf_security.py
   ```
2. Relevant proxy & platform security suites:
   ```bash
   cd /home/ronnie/EcoTrace-AI && pytest -v \
     tests/test_proxy_ssrf_security.py tests/test_phase7_proxy_live.py \
     tests/test_phase7_e2e_accuracy_and_reliability.py tests/test_cloud_phase5_sdk_proxy.py \
     tests/test_cloud_phase4_api_security.py tests/test_m10_platform_security.py tests/test_m6_platform_api.py
   ```
3. Full test suite:
   ```bash
   cd /home/ronnie/EcoTrace-AI && pytest -v
   ```

---

## 6. Remaining Risks

1. **Unexecuted Test Verification (Blocker):** The new path-traversal fix and tests `test_15`–`test_17` have been statically inspected via `read_file` but not yet executed via `pytest` due to the runner failure above.
2. **External Live TLS Verification:** Live HTTPS `sni_hostname` handshakes against external OpenAI/OpenRouter/Groq endpoints remain dependent on online staging / `ECOTRACE_RUN_REAL_TESTS=1`.
3. **Query String Forwarding:** `parsed.query` is still forwarded when present on an allowlisted path (`ecotrace/platform/proxy.py:290-293`), though it cannot alter host, port, or path prefix matching.

---

## 7. Git Status

*(Note: `git status --short` could not execute in this turn due to `run_command` failing with `fork/exec /snap/antigravity-cli/28/bin/agy: permission denied`. Based on the verified status prior to this turn plus files created/edited via file tools in this turn, the expected workspace changes are:)*

- Modified:
  - [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py) *(prior F-02 work, untouched in this turn)*
  - [ecotrace/platform/deployment.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/deployment.py) *(prior F-02 work, untouched in this turn)*
  - [ecotrace/platform/proxy.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py) *(updated in this turn)*
  - [tests/test_phase7_e2e_accuracy_and_reliability.py](file:///home/ronnie/EcoTrace-AI/tests/test_phase7_e2e_accuracy_and_reliability.py) *(prior F-02 work, untouched in this turn)*
  - [tests/test_phase7_proxy_live.py](file:///home/ronnie/EcoTrace-AI/tests/test_phase7_proxy_live.py) *(prior F-02 work, untouched in this turn)*
- Untracked:
  - [PHASE_6_COMPLETE_VALIDATION_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_COMPLETE_VALIDATION_REPORT.md) *(preserved)*
  - [PHASE_6_F02_SSRF_FIX_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_F02_SSRF_FIX_REPORT.md) *(preserved)*
  - [PHASE_6_F02_PATH_TRAVERSAL_FIX_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_F02_PATH_TRAVERSAL_FIX_REPORT.md) *(created in this turn)*
  - [tests/test_proxy_ssrf_security.py](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py) *(updated in this turn)*

---

## 8. Final Status

**`BLOCKED`**
