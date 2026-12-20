# RESQNET PoC — Security and Bug Audit Report

**Audit date:** 2026-12-20  
**Scope:** Complete codebase (`server.py`, `resqnet/core.py`, `simulate.py`, `static/index.html`, `static/style.css`, `static/app.js`, `start.bat`, `tests/`)

---

## 1. Project Overview

- **Architecture:** Single-process Python HTTP server (`ThreadingHTTPServer`) serving a zero-build static SPA (`index.html`, `style.css`, `app.js`) and JSON API backed by SQLite (in-memory by default, file-backed optional via `RESQNET_DB`).
- **Dependencies:** Python standard library only (no `pip` packages, no `npm` packages, no external CDN assets).
- **Components audited:**
  - HTTP routing, authentication/RBAC, request parsing, static file serving, rate limiting, security headers (`server.py`)
  - Incident store, SQLite schema/indexes, state machine, validation, concurrency locking, timeout logic, metrics (`resqnet/core.py`)
  - Frontend DOM rendering, event handling, CSP compliance, forms, modal dialogs, audit table filtering (`static/index.html`, `static/app.js`, `static/style.css`)
  - Windows launcher (`start.bat`) and automated tests (`tests/test_core.py`, `tests/test_security_and_api.py`)

---

## 2. Security Vulnerabilities Found & Fixed

| # | Severity | Vulnerability | Affected file(s) | Root cause & exploitation | Fix implemented | Verification |
|---|---|---|---|---|---|---|
| 1 | **High** | Missing HTTP security headers & CSP | `server.py` | Responses lacked `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, and `Permissions-Policy`, increasing clickjacking, MIME-sniffing, and witness-token referrer-leak risk (`?token=`). | Added security headers to all HTML/static and JSON responses, including strict CSP (`script-src 'self'`). | `test_security_headers_on_index_and_api` + live browser verification (zero CSP errors). |
| 2 | **High** | Missing IP-based rate limiting & HTTP 429 semantics | `server.py`, `resqnet/core.py` | `/api/reports` only rate-limited by phone number, allowing attackers to flood the operator queue using random phone numbers. Rate-limit errors returned HTTP `400` instead of `429`. | Added thread-safe sliding-window `RateLimiter` (does not trust `X-Forwarded-For`) on `/api/reports` (30/min/IP), `/api/demo/seed` (10/min/IP), witness lookups (60/min/IP), and failed auth (30/min/IP). Added `RateLimitError` mapping to HTTP `429` with `Retry-After: 60`. | `test_ip_rate_limit_enforced_429`, `test_rate_limit_raises_rate_limit_error`. |
| 3 | **High** | Inline DOM event handlers blocking strict CSP | `static/app.js` | Dynamic buttons/selects used inline `onclick` and `onchange` strings, incompatible with `script-src 'self'` and fragile against escaping mistakes. | Refactored all dynamic controls to delegated `addEventListener` handlers using `data-*` attributes (`data-case-id`, `data-action`, `data-targets`, `data-prompt`, `data-title`). | Full end-to-end browser workflow verified under strict CSP with zero violations. |
| 4 | **Medium** | Malformed JSON, non-object JSON, negative `Content-Length`, and `NaN`/`Infinity` handling | `server.py`, `resqnet/core.py` | `_body()` did not reject negative `Content-Length`, non-dict JSON (`[]`, `null`, numbers), or decode errors cleanly; `accuracy_m` allowed negative/`NaN`/`Infinity`/non-numeric strings; `json.dumps` allowed `NaN`/`Infinity`. | Hardened `_body()` to reject negative/invalid/oversized lengths and non-dict JSON with HTTP `400`; added finite & range validation for `lat`, `lon`, and `accuracy_m`; enabled `allow_nan=False` in JSON responses; added catch-all `500` returning generic JSON error without stack traces. | `test_malformed_and_oversized_bodies`, `test_nan_inf_and_invalid_accuracy_rejected`. |
| 5 | **Medium** | Weak auth-header parsing, non-constant-time token check, and `401` vs `403` confusion | `server.py` | `_who()` accepted tokens without a strict `Bearer ` scheme, used dictionary lookup instead of constant-time comparison, and returned `403` for unauthenticated requests. | Enforced `Bearer <token>` scheme, constant-time `secrets.compare_digest` matching, `401` for missing/invalid credentials, and `403` for insufficient role. | `test_auth_401_and_rbac_403`. |
| 6 | **Medium** | Default network bind to `0.0.0.0` | `server.py` | Local PoC with demo tokens listened on all LAN interfaces by default. | Changed default bind host to `127.0.0.1` (still overridable via `HOST` env var). | Code inspection + live server verification on `127.0.0.1`. |
| 7 | **Medium** | Insufficient witness token entropy | `resqnet/core.py` | Witness tokens used `secrets.token_urlsafe(12)` (96 bits). | Upgraded to `secrets.token_urlsafe(24)` (192 bits). | `test_witness_token_entropy`. |
| 8 | **Medium** | Unsupported HTTP methods & null-byte static check | `server.py` | `PUT`/`DELETE`/`PATCH` returned default plain-text errors; static file path did not explicitly guard against null bytes. | Added explicit `405 Method Not Allowed` JSON responses and `\x00` guard alongside `resolve()` parent-directory traversal check. | `test_path_traversal_and_methods_blocked`. |

---

## 3. Functional Bugs & Reliability Issues Fixed

| # | Area | Issue | Root cause | Fix implemented | Verification |
|---|---|---|---|---|---|
| 1 | `resqnet/core.py` | `merge_into` allowed self-merge and merging into closed/cancelled cases | Missing target-state and identity validation in `_note()`. | Reject empty target, `target == cid`, and `target` in `TERMINAL` (`CLOSED`/`CANCELLED`). | `test_merge_into_self_and_terminal_rejected`. |
| 2 | `resqnet/core.py` | `haversine_m()` could raise `ValueError` on antipodal points | Floating-point overshoot beyond `1.0` before `math.sqrt`/`math.asin`. | Clamped `h` to `[0.0, 1.0]`. | `test_haversine_antipodal_no_domain_error`. |
| 3 | `resqnet/core.py` | Missing thread lock on read methods under `ThreadingHTTPServer` | `get()`, `events()`, `all_cases()`, `witness_view()`, `responder_view()`, `facility_view()`, `possible_duplicates()`, `metrics()`, and `export()` accessed shared SQLite connection without `self.lock`. | Wrapped all read/export/view methods with `self.lock`. | Verified under concurrent API test suite. |
| 4 | `resqnet/core.py` | Unbounded `reason` length & unclosed SQLite connections | `reason` had no length cap; `Store` lacked `close()` (triggered `ResourceWarning`). | Added `MAX_REASON_LEN = 500`, safe `str()` coercion for `landmark`/`context`/`media_consent`, and `Store.close()`. | `test_reason_and_text_fields_truncated`; zero `ResourceWarning`s in test run. |
| 5 | `static/app.js` | Blob URL memory leak & double-click vulnerability on Export/Seed | `URL.createObjectURL` was never revoked; `#seed` and `#export` buttons were not disabled during async calls. | Added `URL.revokeObjectURL(url)` after export and disabled/re-enabled buttons cleanly in `try/finally`. | Code inspection + verified export/seed handlers. |
| 6 | `static/app.js` | Silent witness polling error toast spam | Failed background poll every 3s showed repeated error toasts. | Passed `silent=true` during background witness polling. | Code inspection. |

---

## 4. Performance & Database Improvements

- Added SQLite indexes:
  - `idx_cases_callback_created ON cases(callback, created)`
  - `idx_cases_state ON cases(state)`
  - `idx_events_case_seq ON events(case_id, seq)`
- Enabled `PRAGMA journal_mode=WAL` when running against a file-backed database (`RESQNET_DB != ":memory:"`).
- Added client-side polling signatures in `static/app.js` so background refreshes do not rebuild the DOM or replay animations when data has not changed.

---

## 5. Testing & Verification Results

- **JavaScript syntax check:** `node --check static/app.js` — **PASS** (`app.js syntax OK`).
- **Automated unit + security + live HTTP API suite:** `py -m unittest discover -s tests -t . -v` — **26/26 PASSED** (0 failures, 0 errors, 0.851s).
- **Scripted simulation:** `py simulate.py` — **PASS** (`RQ-1042` reached `CLOSED`, `RQ-1043` stalled after 180s window and returned to operator; `24/24` attributed events, `1/1` exceptions followed up, `0` silently closed cases).
- **End-to-end live browser verification** (`http://localhost:8092`): **PASS** — Verified Witness submit → Operator review checks & approve → Send task → Responder accept/en route/arrived → Operator send facility summary → Facility view privacy check (no callback number shown) & acknowledge → Operator close → Audit log search filter. **Zero console errors, zero CSP violations, all API calls returned HTTP 200.**

---

## 6. Remaining Limitations (Honest Scope)

These are intentional PoC design choices or infrastructure items outside this local repository:

- **Demo role tokens** (`op-demo`, `resp-07`, `resp-03`, `fac-city`, `fac-north`) are hardcoded for zero-setup walkthroughs. Replace with real OAuth2/OIDC or server-side sessions before any pilot or production deployment.
- **Witness status token in query string** (`?token=`): mitigated with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`, but production should pass tokens in an HTTP header or cookie.
- **TLS / HTTPS & reverse proxy:** Python's `http.server` does not provide production TLS termination or distributed rate limiting (Redis). Deploy behind a hardened reverse proxy (e.g., Nginx/Caddy) with TLS if ever exposed beyond localhost.
- **Database persistence:** Default is `:memory:` SQLite. Set `RESQNET_DB` (or migrate to PostgreSQL) for durable production storage.
- **Dependency scan:** No third-party Python or Node dependencies are used in this repository, so there are no lockfiles or external package vulnerabilities to scan.

---

## 7. Final Assessment Summary

| Metric | Value |
|---|---|
| Initial security status | PoC baseline (missing CSP/headers, IP rate limiting, strict Bearer/401, input edge-case hardening) |
| Final security status | Hardened PoC (no known unaddressed Critical or High issues in code; PoC demo-auth limits documented) |
| Confirmed security issues found & fixed | 8 (3 High, 5 Medium) |
| Functional / reliability bugs fixed | 6 |
| Automated tests executed | 26 (13 existing + 13 new security/API integration tests) |
| Automated tests passed | 26 |
| Automated tests failed | 0 |
| Browser E2E checks | Passed (zero console errors, zero CSP violations) |
