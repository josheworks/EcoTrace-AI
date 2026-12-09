# Adomo Cloud — Phase 6 Security Fix Report: F-02 (Proxy SSRF)

**Date:** 2026-12-09  
**Repository:** `/home/ronnie/EcoTrace-AI`  
**Branch:** `main`  
**Final Status:** **FIXED**

---

## 1. Original Vulnerability and Root Cause

Two compounding SSRF flaws existed in the HTTP LLM proxy (`ecotrace/platform/proxy.py`, lines `104–148`, and `ecotrace/dashboard/app.py`, line `415`):

1. **Default-Open Upstream Override (`allowed_upstreams=None`):**
   - `DeploymentConfig.proxy_allowed_upstreams` defaults to `[]`, which `create_app()` converted to `allowed_upstreams=cfg.proxy_allowed_upstreams or None` (`app.py:415`).
   - `_resolve_upstream_target()` only checked `if allowed_upstreams:`, so whenever `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` was unset/empty, any caller with an `ingest`-scoped API key could send `X-EcoTrace-Upstream-URL` or `X-Upstream-Base-URL` pointing to arbitrary loopback (`127.0.0.1`, `[::1]`), private RFC-1918 networks, or cloud metadata addresses (`169.254.169.254`).
2. **Unsafe String-Prefix Allowlist Matching & Missing Transport Defenses:**
   - When `allowed_upstreams` was configured, `_resolve_upstream_target()` checked `base_url.lower().startswith(a.lower())` without host/port/path boundary validation, allowing `https://api.openai.com.attacker.test/v1` when `https://api.openai.com` was allowlisted.
   - No checks blocked embedded URL credentials, non-HTTPS schemes in SaaS mode, unexpected ports, private/loopback/link-local/multicast/reserved/unspecified IPs (IPv4 or IPv6), DNS resolution to internal IPs, DNS rebinding between validation and socket connect, or HTTP `3xx` redirects.

---

## 2. Files Changed and Why

| File | Change Summary | Purpose |
|---|---|---|
| [ecotrace/platform/proxy.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/proxy.py) | Replaced `_resolve_upstream_target` prefix matching with strict `urlsplit` validation (`_parse_allowlist_entry`, `_parse_and_validate_target_url`, `_matches_allowlist_rule`), default-deny on per-request upstream overrides when allowlist is empty, `_is_blocked_ip` (IPv4/IPv6 + IPv4-mapped/6to4/Teredo), single-shot DNS resolution & IP pinning (`_resolve_and_validate_ips`, `_validate_and_pin_upstream`, `Host` header + `sni_hostname`), and `_create_async_client` (`follow_redirects=False`, `trust_env=False`) plus explicit blocking of `301`/`302`/`303`/`307`/`308` redirects (`502`). | Eliminates default-open SSRF, prefix bypass, IP/DNS SSRF, DNS rebinding, credential forwarding to untrusted targets, and redirect-based SSRF. |
| [ecotrace/platform/deployment.py](file:///home/ronnie/EcoTrace-AI/ecotrace/platform/deployment.py) | Added `proxy_require_https: bool = True` (`ECOTRACE_PROXY_REQUIRE_HTTPS`) and enforced `ConfigurationError` if `mode == "saas"` and `proxy_require_https=False`. | Ensures HTTPS-only upstream policy by default and prevents insecure HTTP downgrade in SaaS deployments. |
| [ecotrace/dashboard/app.py](file:///home/ronnie/EcoTrace-AI/ecotrace/dashboard/app.py#L408-L418) | Passed `allowed_upstreams=list(cfg.proxy_allowed_upstreams)` and `require_https=cfg.proxy_require_https` to `create_proxy_router(...)`. | Preserves explicit empty allowlist (`[]`) and passes HTTPS requirement into the proxy router. |
| [tests/test_phase7_proxy_live.py](file:///home/ronnie/EcoTrace-AI/tests/test_phase7_proxy_live.py) | Updated mock-upstream harness to configure `proxy_allowed_upstreams=["https://mock-upstream.ecotrace.test"]`, request `https://mock-upstream.ecotrace.test/v1`, and route pinned test IP `93.184.216.34` via test-only `_LoopbackMockTransport` without weakening production SSRF checks. | Preserves all existing Phase 7 live proxy assertions (streaming, timeouts, retries, concurrency) under the hardened default-deny/HTTPS/non-loopback proxy rules. |
| [tests/test_phase7_e2e_accuracy_and_reliability.py](file:///home/ronnie/EcoTrace-AI/tests/test_phase7_e2e_accuracy_and_reliability.py) | Updated `test_p7_05_...` proxy fixture to use `proxy_allowed_upstreams=["https://mock-upstream.ecotrace.test"]` and `_patch_mock_upstream_network`. | Preserves E2E data-accuracy validation without relying on vulnerable unallowlisted `http://127.0.0.1` overrides. |
| [tests/test_proxy_ssrf_security.py](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py) | Added 11 test methods covering all 14 required SSRF regression scenarios. | Provides permanent regression coverage for F-02. |

### Configuration Notes
- **Existing `ECOTRACE_PROXY_ALLOWED_UPSTREAMS`:** Now strictly required whenever clients send `X-EcoTrace-Upstream-URL` or `X-Upstream-Base-URL`. When unset, built-in `DEFAULT_PROVIDER_UPSTREAMS` (`openai`, `openrouter`, `groq`) and server-configured `ECOTRACE_PROXY_UPSTREAM_URL` remain functional (subject to HTTPS and public-IP DNS validation), while all per-request override headers return `403`.
- **New `ECOTRACE_PROXY_REQUIRE_HTTPS` (default `true`):** Rejects `http://` upstreams unless explicitly set to `false` in `self_hosted` mode; `saas` mode always requires `proxy_require_https=True`.

---

## 3. Security Behavior Before and After the Fix

| Aspect | Before Fix | After Fix |
|---|---|---|
| **Unset `ECOTRACE_PROXY_ALLOWED_UPSTREAMS` + override header** | Permitted any URL (including `127.0.0.1`, `169.254.169.254`) | Rejected (`403`) before any DNS or HTTP operation |
| **Allowlist matching (`https://api.openai.com`)** | `startswith()` accepted `https://api.openai.com.attacker.test` | `urlsplit` exact scheme, exact host, exact port, and `/`-bounded path prefix; rejects `api.openai.com.attacker.test` (`403`) |
| **Scheme & port validation** | Accepted `http://` and arbitrary ports (`:22`, `:6379`, `:8443`) | HTTPS enforced by default (`403` for `http://`); non-default ports rejected (`403`) unless explicitly allowlisted; malformed ports/schemes rejected (`422`) |
| **Embedded credentials & control chars** | Not rejected | Rejected (`422`) for `user:pass@`, `@` in authority, `#` fragments, backslashes, whitespace/control chars |
| **Blocked IP ranges (IPv4 & IPv6)** | Allowed all literal/resolved internal IPs | Blocks loopback (`127.0.0.0/8`, `::1`), private (`10/8`, `172.16/12`, `192.168/16`, `fc00::/7`), link-local/metadata (`169.254/16`, `fe80::/10`), multicast, reserved, unspecified (`0.0.0.0`, `::`), and IPv4-mapped/6to4/Teredo equivalents (`403`) |
| **DNS resolution & rebinding** | No DNS check; `httpx` resolved DNS directly at dial time | Single-shot `socket.getaddrinfo` validates all returned IPs; dials pinned public IP directly with `Host` header + `extensions={"sni_hostname": host}` and `trust_env=False` |
| **HTTP Redirects (`3xx`)** | `httpx` client did not block `3xx` redirect responses | `follow_redirects=False` and `301`/`302`/`303`/`307`/`308` blocked (`502 upstream_redirect_blocked`) without dialing `Location` or leaking `Location` |
| **Sensitive headers (`Authorization`, etc.)** | Stripped proxy auth, forwarded provider auth only after auth check | Validation & IP checks run before building outbound request or creating `AsyncClient`; untrusted upstreams never receive credentials |

---

## 4. Tests Added

Created [tests/test_proxy_ssrf_security.py](file:///home/ronnie/EcoTrace-AI/tests/test_proxy_ssrf_security.py) (`11` test methods covering all `14` required scenarios):
1. `test_01_unset_allowlist_rejects_arbitrary_upstream_overrides_and_hides_creds`
2. `test_02_and_03_explicit_allowlist_and_exact_hostname_matching`
3. `test_04_prefix_bypass_subdomain_suffix_rejected`
4. `test_05_http_rejected_when_https_required`
5. `test_06_unexpected_ports_and_unsupported_schemes_rejected`
6. `test_07_embedded_credentials_rejected`
7. `test_08_09_10_ipv4_ipv6_link_local_metadata_and_reserved_ips_rejected`
8. `test_11_dns_resolution_to_blocked_ip_rejected_and_rebinding_pinned`
9. `test_12_redirects_cannot_bypass_upstream_validation`
10. `test_13_ingest_and_dashboard_keys_cannot_bypass_upstream_policy`
11. `test_14_existing_approved_default_providers_remain_functional`

---

## 5. Exact Commands Executed

1. **Focused F-02 SSRF tests:**
   ```bash
   cd /home/ronnie/EcoTrace-AI && PYTHONPATH=/home/ronnie/EcoTrace-AI /tmp/ecotrace_audit_venv/bin/python3 -m pytest -v tests/test_proxy_ssrf_security.py
   ```
2. **Relevant proxy and platform security suites:**
   ```bash
   cd /home/ronnie/EcoTrace-AI && PYTHONPATH=/home/ronnie/EcoTrace-AI /tmp/ecotrace_audit_venv/bin/python3 -m pytest -v \
     tests/test_proxy_ssrf_security.py tests/test_phase7_proxy_live.py \
     tests/test_phase7_e2e_accuracy_and_reliability.py tests/test_cloud_phase5_sdk_proxy.py \
     tests/test_cloud_phase4_api_security.py tests/test_m10_platform_security.py tests/test_m6_platform_api.py
   ```
3. **Full test suite:**
   ```bash
   cd /home/ronnie/EcoTrace-AI && PYTHONPATH=/home/ronnie/EcoTrace-AI /tmp/ecotrace_audit_venv/bin/python3 -m pytest -v
   ```

---

## 6. Test Results

| Run | Passed | Failed | Skipped | Warnings | Duration |
|---|---:|---:|---:|---:|---:|
| Focused `tests/test_proxy_ssrf_security.py` | **11** | 0 | 0 | 1 | 2.01s |
| Proxy + Platform Security Suites (7 files) | **36** | 0 | 0 | 1 | 10.26s |
| Full Suite (`tests/`) | **185** | 0 | **3** | 1 | 19.52s |

- **Skipped tests (`3`):** `tests/test_smoke_providers.py` (`test_gemini_smoke`, `test_groq_smoke`, `test_openrouter_smoke`) — gated on `ECOTRACE_RUN_REAL_TESTS=1` and live provider API keys.
- **Warning (`1`):** `StarletteDeprecationWarning: Using 'httpx' with 'starlette.testclient' is deprecated; install 'httpx2' instead.`

---

## 7. Remaining Risks or Limitations

1. **External Live Provider Verification:** Because outbound real-provider smoke tests are skipped in this environment (`ECOTRACE_RUN_REAL_TESTS=1` unset), live TLS handshakes with `sni_hostname` against external OpenAI/OpenRouter/Groq endpoints were validated structurally via `httpcore` inspection and mocked `AsyncBaseTransport`, not against live external TLS servers.
2. **CNAME / Local Resolver Trust:** DNS resolution relies on the host OS resolver (`socket.getaddrinfo`); internal split-horizon DNS configured on the host OS itself would still be resolved unless blocked by `_is_blocked_ip`.
3. **Existing Phase 6 Findings Untouched:** Per mission scope, `F-01`, `F-03`, `F-04`, `F-06`–`F-11` remain unmodified and open for their respective fix missions.

---

## 8. Git Status After the Work

```text
 M ecotrace/dashboard/app.py
 M ecotrace/platform/deployment.py
 M ecotrace/platform/proxy.py
 M tests/test_phase7_e2e_accuracy_and_reliability.py
 M tests/test_phase7_proxy_live.py
?? PHASE_6_COMPLETE_VALIDATION_REPORT.md
?? PHASE_6_F02_SSRF_FIX_REPORT.md
?? tests/test_proxy_ssrf_security.py
```

*(All existing untracked files such as `PHASE_6_COMPLETE_VALIDATION_REPORT.md` were preserved; no commits, pushes, or deployments were performed.)*

---

## 9. Final Status

**`FIXED`**
