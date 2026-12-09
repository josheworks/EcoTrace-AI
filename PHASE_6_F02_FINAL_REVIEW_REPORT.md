# Adomo Cloud — Phase 6 F-02 SSRF Final Independent Review Report

**Date:** 2026-12-09  
**Repository:** `/home/ronnie/EcoTrace-AI`  
**Branch:** `main`  
**Review Scope:** Read-only independent review of F-02 (Proxy SSRF, Allowlist Validation, Path Traversal, DNS Pinning, Redirect Blocking, HTTPS Enforcement, Credential Handling, and Regression Tests).  
**Final Recommendation:** **`PASS`** *(Offline code security controls and regression suite pass; live outbound TLS-with-SNI dialing and external provider endpoints remain unverified in automated tests and require staging smoke validation prior to production rollout.)*

---

## 1. Independent Implementation Review Findings

| Security Domain | Verdict | Source References | Evidence & Assessment |
|---|---|---|---|
| **1. Path traversal, URL normalization & encoded separators** | **PASS** | [ecotrace/platform/proxy.py (L133–L175, L224–L225, L280–L286, L318–L320)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L133-L175) | `_validate_raw_url_chars()` rejects whitespace, control characters (`<= 0x20`, `0x7F`), and backslashes (`\`). `_validate_safe_url_path()` rejects `\` and `\x00`, runs up to 4 iterative `unquote()` passes (catching single, double, and triple encoding), blocks `%2f`, `%5c`, and `%00` (case-insensitive) and `.`/`..` segments at every layer, and runs a final `.replace("\\", "/")` segment check. Crucially, `_parse_and_validate_target_url()` runs `_validate_safe_url_path()` **before** `.rstrip("/")` or appending `/chat/completions`, and never normalizes/decodes `raw_path` in `canonical_url` or `pinned_url`, preventing a rejected path from collapsing into an allowed one. `_parse_allowlist_entry()` also validates allowlist `path_prefix` rules, and `_matches_allowlist_rule()` re-checks `.`/`..` segments as defense in depth. |
| **2. Allowlist matching & default-deny policy** | **PASS** | [ecotrace/platform/proxy.py (L177–L236, L306–L326, L417–L461)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L177-L236), [ecotrace/dashboard/app.py (L408–L418)](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py#L408-L418) | When `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` is unset/empty (`allowed_upstreams=list(cfg.proxy_allowed_upstreams)` in `app.py:415`), per-request overrides (`X-EcoTrace-Upstream-URL`, `X-Upstream-Base-URL`) fail closed with `HTTP 403` before DNS or HTTP execution (`L429–L434`). When configured, `_parse_allowlist_entry()` forbids `*` wildcards, embedded credentials, queries, fragments, invalid ports, and traversal, normalizing hosts via `.rstrip(".").lower()`. `_matches_allowlist_rule()` enforces exact scheme (if specified), exact host, exact port (explicit or scheme default), and `/`-bounded `path_prefix` (`target.path == rule.path_prefix or target.path.startswith(f"{rule.path_prefix}/")`). Lookalikes such as `api.openai.com.attacker.test`, sibling subdomains, `/v1evil`, and unexpected ports (`:8443`, `:22`, `:6379`) are rejected (`403`). Note operationally: once `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` is non-empty, default providers (`DEFAULT_PROVIDER_UPSTREAMS`: `openai`, `openrouter`, `groq`) must also satisfy an allowlist rule if used (`L449–L454`). |
| **3. Private / internal IP rejection** | **PASS** | [ecotrace/platform/proxy.py (L109–L130, L329–L377)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L109-L130) | `_is_blocked_ip()` blocks `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, `is_unspecified`, and `not is_global` (catching RFC-1918, `127.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, `::1`, `fc00::/7`, `fe80::/10`, `ff00::/8`, `::`), and recursively unwraps IPv6 `ipv4_mapped`, `sixtofour`, and `teredo` addresses. Runs on both IP literals and every DNS-resolved address in `_resolve_and_validate_ips()`, failing closed (`403`) if **any** returned record is blocked. |
| **4. DNS validation, pinning & TLS SNI** | **PASS (with mocked-TLS caveat)** | [ecotrace/platform/proxy.py (L329–L377, L464–L477, L771–L793, L905–L917)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L464-L477) | `_validate_and_pin_upstream()` performs a single `socket.getaddrinfo(..., type=socket.SOCK_STREAM)` lookup in a worker thread, validates all IPs, and constructs `pinned_url` with the selected public IP literal as netloc, while setting `Host: validated.host_header` and `extensions={"sni_hostname": validated.host}` on outgoing `httpx` requests (reused across retries). This eliminates TOCTOU DNS rebinding between validation and TCP connection. Alternate IPv4 notations (`2130706433`, `0177.0.0.1`, `127.1`) are not accepted as `ipaddress` literals, so they go through `getaddrinfo` and are blocked by `_is_blocked_ip()` when resolved to `127.0.0.1`. |
| **5. Redirect blocking & env proxy bypass prevention** | **PASS** | [ecotrace/platform/proxy.py (L78, L380–L386, L843–L872, L970–L1002)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L380-L386) | `_create_async_client()` sets `follow_redirects=False` and `trust_env=False` (preventing `HTTP_PROXY`/`HTTPS_PROXY` environment hijacking). Both non-streaming (`L843–L872`) and streaming (`L970–L1002`) paths explicitly block `301`, `302`, `303`, `307`, and `308` with `HTTP 502` (`upstream_redirect_blocked`), close upstream streams/clients, and never expose `Location` or dial the redirect target. |
| **6. HTTPS enforcement & SaaS guard** | **PASS** | [ecotrace/platform/deployment.py (L51, L77–L80, L139–L141)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/deployment.py#L77-L80), [ecotrace/platform/proxy.py (L201–L204, L260–L263)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L260-L263) | `DeploymentConfig.proxy_require_https` defaults to `True` (`ECOTRACE_PROXY_REQUIRE_HTTPS`, default `"true"`). Setting `proxy_require_https=False` in `mode="saas"` raises `ConfigurationError`. When `require_https=True`, `http://` allowlist rules raise `ConfigurationError` and `http://` request targets fail with `403`. |
| **7. Authentication, scope enforcement & credential handling** | **PASS** | [ecotrace/platform/proxy.py (L51–L60, L389–L414, L480–L502, L635–L656, L714–L775)](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py#L635-L656) | `_authenticate_proxy()` runs first (`401` on invalid/missing/expired/revoked key, `403` unless key has `ingest` scope). Target/allowlist/HTTPS/IP/DNS validation completes before `_build_upstream_headers()` or `_create_async_client()`, ensuring blocked upstreams never receive credentials. `_extract_proxy_auth_and_upstream_auth()` separates Adomo keys (`et_live_...` / `ACCEPTED_KEY_PREFIXES`) from provider keys, and `_build_upstream_headers()` strips hop-by-hop headers, internal proxy headers (`x-api-key`, `x-ecotrace-key`, `x-adomo-key`, `x-provider-api-key`, `x-upstream-authorization`, `x-upstream-base-url`), any `x-ecotrace-*` / `x-adomo-*` headers, and incoming `authorization` before selectively setting `Authorization: upstream_auth`. |

---

## 2. Test Coverage & Verification Audit ([tests/test_proxy_ssrf_security.py](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py))

The focused SSRF suite contains **14 `test_*` methods** (`test_01` through `test_17`, where `test_02_and_03` and `test_08_09_10` combine scenarios):

### Genuinely Exercised (Real FastAPI App, SQLite Store, Validation & Policy Code)
- End-to-end FastAPI `create_app()` + `TestClient` routing across `/v1/chat/completions`, `/proxy/{provider}/v1/chat/completions`, `/api/v1/proxy/chat/completions`, and `/api/v1/proxy/{provider}/v1/chat/completions` (`test_13`, `test_14`).
- Real API key creation, authentication, and `ingest` vs `dashboard` scope enforcement (`test_13`).
- Real `DeploymentConfig` & `DeploymentConfig.from_env()` validation for `ECOTRACE_PROXY_REQUIRE_HTTPS` (`test_05`, `test_17`).
- Real URL parsing, char validation, `_validate_safe_url_path()` path traversal/encoded-separator checks (`..`, `.`, `%2e%2e`, `%2E%2E`, `%2e`, `.%2e`, `%252e%252e`, `%2f`, `%2F`, `%5c`, `%5C`), `_parse_allowlist_entry()`, `_matches_allowlist_rule()`, embedded credential/fragment rejection, and `_is_blocked_ip()` on IPv4/IPv6/IPv4-mapped literals (`test_01`–`test_10`, `test_15`, `test_17`).
- `_resolve_and_validate_ips()` mixed good+blocked IP fail-closed logic and single-lookup DNS pinning behavior (`test_11`).

### Mocked or Substituted in Automated Tests
1. **DNS Resolution (`_resolve_hostname_ips` / `socket.getaddrinfo`):** Mocked in `test_02`–`test_06`, `test_11`–`test_17` to return deterministic test IPs (`93.184.216.34`, `127.0.0.1`, etc.) cleanly offline without internet/DNS dependencies. Note specifically that `test_16` (`2130706433`, `0177.0.0.1`, `127.1`) mocks `socket.getaddrinfo` to return `127.0.0.1`, testing EcoTrace's post-resolution guard rather than the live OS resolver (`libc`).
2. **Outbound HTTP/TLS Transport (`_create_async_client`):** Mocked to inject in-memory `_RecordingTransport` in `tests/test_proxy_ssrf_security.py` (asserting outgoing `pinned_url`, `Host` header, `extensions["sni_hostname"]`, `Authorization`, and `0` transport calls on rejected inputs). In [tests/test_phase7_proxy_live.py](file:///home/ronnie/EcoTrace-AI/tests/test_phase7_proxy_live.py), `_LoopbackMockTransport` routes `93.184.216.34` over plain HTTP to a local `ThreadingHTTPServer` (`127.0.0.1`).

---

## 3. User-Executed Terminal Test Evidence

*(Observed from user-executed terminal output on Ubuntu; not re-run by the agent because `run_command` in this environment was blocked with `fork/exec /snap/antigravity-cli/28/bin/agy: permission denied`.)*

- **Environment:** Python `3.14.4`, `pytest 9.2.0`
- **Focused F-02 SSRF Suite (`tests/test_proxy_ssrf_security.py`):** **14 passed**, 0 failed, **1 warning**
- **Full Test Suite:** **188 passed**, **3 skipped**, **0 failed**, **1 warning**
- **Skipped Tests (`3`):** Live-provider smoke tests in [tests/test_smoke_providers.py](file:///home/ronnie/EcoTrace-AI/tests/test_smoke_providers.py) (`test_openrouter_smoke`, `test_groq_smoke`, `test_gemini_smoke`), disabled because `ECOTRACE_RUN_REAL_TESTS=1` was not set.

---

## 4. Remaining Limitations and Unverified Live Behavior

1. **No Live Outbound TLS + SNI Handshake Test Against Real `httpcore` / `AsyncHTTPTransport`:** While `req_extensions = {"sni_hostname": validated.host}` and `Host: validated.host_header` are verified on outgoing `httpx.Request` objects via `_RecordingTransport`, neither `test_proxy_ssrf_security.py` nor `test_phase7_proxy_live.py` executes an end-to-end TLS handshake over real `httpx.AsyncHTTPTransport` to an HTTPS endpoint (nor is live production validation claimed).
2. **No Live Provider Smoke Verification:** The 3 skipped tests in `test_smoke_providers.py` were not executed (and those smoke tests target SDK direct calls rather than proxy routes).
3. **OS Resolver Reliance for Alternate IPv4 Syntax:** Rejecting `2130706433`, `0177.0.0.1`, and `127.1` relies on the host OS `socket.getaddrinfo()` normalizing them to `127.0.0.1` (`test_16` mocks `getaddrinfo`).
4. **Defense-in-Depth Minor Notes (Non-Blocking for F-02):**
   - Matrix/semicolon path parameters (e.g., `/v1/..;/admin`) are not treated as dot segments (`split("/")` inspects `"..;"`, not `".."`). Standard Python/OpenAI/cloud API upstreams do not normalize `;` segments, though heterogeneous reverse proxies behind an allowlisted domain could.
   - Allowlisted query strings (`parsed.query`) are preserved and logged inside telemetry `metadata["upstream_url"]` (`proxy.py:830, 894, 957, 1080`). Operators should avoid secrets in upstream override query parameters.
   - `httpx`'s `follow_redirects=False` prevents automatic `3xx` chasing, while explicit proxy blocking applies to `301`, `302`, `303`, `307`, and `308` (leaving `300` passed back as a non-redirected status).

---

## 5. Git Status & Files Context

*(Note: `git -C /home/ronnie/EcoTrace-AI status --short` could not execute in this turn due to `run_command` failing with `fork/exec /snap/antigravity-cli/28/bin/agy: permission denied`. No application or test source files were modified during this review; only this report was added.)*

- **Application & Test Files Reviewed (Modified/Added in Prior F-02 Missions, Untouched Here):**
  - [ecotrace/platform/proxy.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py)
  - [ecotrace/platform/deployment.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/deployment.py)
  - [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py)
  - [tests/test_proxy_ssrf_security.py](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py)
  - [tests/test_phase7_proxy_live.py](file:///home/ronnie/EcoTrace-AI/tests/test_phase7_proxy_live.py)
  - [tests/test_phase7_e2e_accuracy_and_reliability.py](file:///home/ronnie/EcoTrace-AI/tests/test_phase7_e2e_accuracy_and_reliability.py)
- **Reports Preserved / Created:**
  - [PHASE_6_COMPLETE_VALIDATION_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_COMPLETE_VALIDATION_REPORT.md) *(preserved)*
  - [PHASE_6_F02_SSRF_FIX_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_F02_SSRF_FIX_REPORT.md) *(preserved)*
  - [PHASE_6_F02_PATH_TRAVERSAL_FIX_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_F02_PATH_TRAVERSAL_FIX_REPORT.md) *(preserved)*
  - [PHASE_6_F02_FINAL_REVIEW_REPORT.md](file:///home/ronnie/EcoTrace-AI/PHASE_6_F02_FINAL_REVIEW_REPORT.md) *(created in this review)*

---

## 6. Final Recommendation

**`PASS`**

**Reasons:**
1. Independent inspection confirms that F-02 root causes and follow-up path-traversal findings are thoroughly remediated in [ecotrace/platform/proxy.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py), [ecotrace/platform/deployment.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/deployment.py), and [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py), covering default-deny overrides, strict `urlsplit` allowlist matching, pre-normalization path-traversal and encoded-separator rejection, private/internal/IPv6 IP blocking, single-shot DNS pinning with `Host` + `sni_hostname`, `3xx` redirect blocking, HTTPS enforcement, and credential isolation.
2. User-executed Ubuntu terminal verification confirms **14/14 passed** in [tests/test_proxy_ssrf_security.py](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py) and **188 passed, 3 skipped, 0 failed** across the full suite on Python 3.14.4 / pytest 9.2.0.
3. No F-02 code defects were found; remaining gaps are strictly live-environment validation (real TLS-with-SNI socket handshake and external provider smoke execution), which should be verified in staging before production deployment.
