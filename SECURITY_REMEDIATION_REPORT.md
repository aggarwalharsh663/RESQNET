# RESQNET PoC — Complete Security, Bug Fix, Workflow & Performance Remediation Report

**Date:** 2026-12-20  
**Scope:** Full remediation across Phases 0–10 (`resqnet/core.py`, `server.py`, `simulate.py`, `static/index.html`, `static/style.css`, `static/app.js`, `build_release.py`, `tests/`)

---

## 1. Executive Summary

Starting from a working local PoC (`26/26` baseline tests passing), this remediation addressed all identified authentication, authorization, CSRF, performance, pagination, rate-limiting, workflow state-machine, stale-approval, privacy, transaction/audit immutability, ID-reuse, HTTP parser, frontend state/idempotency, misleading-metric, and release-packaging issues.

All **40/40 automated tests pass**, `simulate.py` passes cleanly, `node --check static/app.js` passes, and `dist/resqnet-release.zip` passes archive hygiene verification.

---

## 2. Finding-by-Finding Results

| # | Area / Finding | Severity | Root Cause | Files Modified | Fix Implemented | Regression Test | Status |
|---|---|---|---|---|---|---|---|
| 1 | Hardcoded role tokens in frontend (`op-demo`, `resp-07`, etc.) | **Critical** | Browser JS embedded static demo role tokens and bypassed authentication. | `server.py`, `static/app.js`, `static/index.html`, `static/style.css` | Removed all hardcoded tokens from frontend. Implemented server-side `SessionStore` (CSPRNG tokens, TTL expiration, revocation on logout), `HttpOnly; SameSite=Strict` cookies, `X-CSRF-Token` validation, `Origin` check, env-configured/ephemeral startup passcodes, and sign-in UI panels. | `test_no_hardcoded_tokens_in_frontend`, `test_cookie_login_csrf_logout_and_expiry`, `test_auth_401_and_rbac_403` | **FIXED AND VERIFIED** |
| 2 | Quadratic duplicate detection DoS | **Critical** | `possible_duplicates()` scanned every case for every query (`O(N^2)` in `/api/cases`). | `resqnet/core.py`, `server.py` | Replaced full table scan with indexed temporal + spatial bounding-box SQLite query (`idx_cases_created_lat_lon`) followed by exact Haversine distance check. Skipped duplicate scan for terminal cases. | `test_indexed_duplicate_detection_matches_exact_haversine` + benchmark (11.1× faster at N=5,000) | **FIXED AND VERIFIED** |
| 3 | Unbounded API responses & missing pagination | **High** | `/api/cases` and `/api/audit` returned full tables in memory. | `resqnet/core.py`, `server.py`, `static/app.js` | Added bounded pagination (`limit` default 50, max 200, `offset`), explicit sort allowlists, filtering, and UI Prev/Next pager controls. | `test_end_to_end_api_and_privacy`, code inspection | **FIXED AND VERIFIED** |
| 4 | Incomplete endpoint rate limiting | **High** | Rate limiting did not cover read, action, login, audit, and export endpoints individually. | `server.py` | Added thread-safe per-endpoint IP sliding-window rate limits (never trusting `X-Forwarded-For`) returning HTTP `429` with `Retry-After: 60`. | `test_ip_rate_limit_enforced_429` | **FIXED AND VERIFIED** |
| 5 | Workflow bypass: un-escalated `send_task` from `STALLED` | **Critical** | Operators could re-send a `STALLED` case directly without escalating or recording a reason. | `resqnet/core.py`, `simulate.py`, `static/app.js` | Enforced server-side check requiring an `escalate` event after the latest `stall` transition plus a non-empty `reason`. Fixed `from_state != to_state` bug in stall lookup. | `test_stalled_send_task_requires_escalation_and_reason`, `test_no_acceptance_stalls_back_to_operator` | **FIXED AND VERIFIED** |
| 6 | Stale approval / concurrent operator race | **Critical** | No optimistic concurrency control; changing location didn't invalidate prior duplicate check. | `resqnet/core.py`, `server.py`, `static/app.js` | Added `version` column & `ConflictError` (`HTTP 409`). Changing landmark resets `duplicates_checked=0`. Frontend sends `expected_version` and handles `409` gracefully. | `test_optimistic_concurrency_conflict_rejected`, `test_landmark_change_invalidates_duplicate_check` | **FIXED AND VERIFIED** |
| 7 | Duplicate merge into `ACKNOWLEDGED` / closed cases | **High** | `merge_into` did not reject `ACKNOWLEDGED` target cases. | `resqnet/core.py` | Atomic transaction revalidates both source and target; rejects `ACKNOWLEDGED`, `CLOSED`, `CANCELLED`, empty, and self targets. | `test_merge_into_acknowledged_rejected`, `test_merge_into_self_and_terminal_rejected` | **FIXED AND VERIFIED** |
| 8 | Stuck `ARRIVED` cases without summary | **High** | No explicit operator recovery transition from `ARRIVED` without facility acknowledgement. | `resqnet/core.py`, `static/app.js` | Added `ARRIVED`, `ASSIGNED`, `EN_ROUTE` to `cancel` allowed states (requires authorized operator + reason + audit event; no silent auto-close). | `test_arrived_case_can_be_cancelled_with_reason` | **FIXED AND VERIFIED** |
| 9 | Subsequent facility summary missing overdue flag | **High** | Historical `flag_ack_overdue` suppressed future flags for a second summary. | `resqnet/core.py` | Switched check to compare monotonic event `seq` against the latest `send_summary` event `seq` (immune to same-second clock ticks). | `test_second_facility_summary_gets_fresh_overdue_flag` | **FIXED AND VERIFIED** |
| 10 | Sensitive data leakage in exports & facility context | **Critical** | Core `export()` serialized raw `witness_token` and `callback`; `facility_view()` forwarded raw free-text `context`. | `resqnet/core.py`, `server.py` | Implemented explicit field-allowlist export (`/api/export`, no `witness_token`, masked callback) and server-side phone/email redaction in `facility_view()` and audit reasons. | `test_export_and_facility_privacy_redaction`, `test_idempotency_key_and_http_hardening` | **FIXED AND VERIFIED** |
| 11 | Non-atomic transactions, mutable audit log, ID reuse | **Critical** | `_next_id()` used `COUNT(*)`, `events` allowed `UPDATE`/`DELETE`, missing `event_id`/`correlation_id`. | `resqnet/core.py` | Added `BEGIN IMMEDIATE`/rollback `_tx()` wrapper, monotonic `counters` table, `event_id` + `correlation_id`, and SQLite `BEFORE UPDATE`/`BEFORE DELETE` immutability triggers. | `test_audit_events_immutable_and_ids_never_reused` | **FIXED AND VERIFIED** |
| 12 | HTTP parser & input validation gaps | **High** | Accepted unexpected JSON fields, deep nesting, `Transfer-Encoding` ambiguity, duplicate `Content-Length`, arbitrary `Content-Type`, no socket timeout. | `server.py` | Added `timeout=10`, rejected `Transfer-Encoding`, duplicate/negative `Content-Length`, wrong `Content-Type` (`415`), oversized bodies (`413` with safe drain on Windows), nesting depth > 16 (`400`), and unexpected fields (`400`). | `test_idempotency_key_and_http_hardening`, `test_malformed_and_oversized_bodies` | **FIXED AND VERIFIED** |
| 13 | Duplicate submissions & misleading `exceptions_followed_up` metric | **High** | Trivial operator `note` counted as `exceptions_followed_up: 1/1`; no server-side `Idempotency-Key`. | `resqnet/core.py`, `server.py`, `static/app.js` | Required substantive recovery action (`escalate`, `send_task`, `cancel`, `close`) after latest exception transition (`from_state != to_state`); added `exception_notes_only` counter and `IdempotencyCache` TTL cache (`Idempotency-Key`). | `test_trivial_note_does_not_count_as_exception_followup`, `test_idempotency_key_and_http_hardening` | **FIXED AND VERIFIED** |
| 14 | Release packaging hygiene | **High** | Risk of shipping `.git/`, `__pycache__/`, `*.pyc`, `.db`, `.env*`. | `build_release.py` | Created clean release packager excluding dev/secret artifacts + SHA-256 checksum and automated hygiene verification. | `test_release_archive_hygiene` | **FIXED AND VERIFIED** |

---

## 3. Security Improvements Summary

- **Auth & Sessions:** Zero hardcoded frontend tokens; CSPRNG sessions with TTL expiration & logout revocation; `HttpOnly; SameSite=Strict` cookies; `X-CSRF-Token` + `Origin` validation on cookie-authenticated state-changing requests.
- **Authorization & RBAC:** Independent server-side checks on every protected route; `ForbiddenError` returns HTTP `403`; missing/invalid/expired/revoked credentials return HTTP `401`.
- **Privacy & Audit:** Server-side phone/email redaction in facility payloads, exports, and audit reasons; explicit allowlist exports (`witness_token` stripped, callbacks masked); append-only `events` table protected by SQLite triggers; correlation IDs (`X-Request-Id`).
- **HTTP & Abuse Hardening:** Strict CSP (`script-src 'self'`), security headers, per-endpoint IP rate limiting (`429` + `Retry-After`), `Idempotency-Key` replay protection, JSON depth/size/schema enforcement (`400`/`413`/`415`).

---

## 4. Performance Benchmark (Duplicate Detection)

Measured locally comparing the new indexed temporal + spatial bounding-box `Store.possible_duplicates()` against the original naive pairwise Haversine scan (`200` queries per dataset size):

| Dataset Size (N) | Indexed Query Time | Naive Pairwise Time | Speedup |
|---:|---:|---:|---:|
| 100 | 38.86 ms | 41.82 ms | **1.1×** |
| 500 | 57.12 ms | 108.90 ms | **1.9×** |
| 1,000 | 132.16 ms | 345.40 ms | **2.6×** |
| 5,000 | 138.82 ms | 1,542.64 ms | **11.1×** |

Exact parity with brute-force Haversine matching is verified in `test_indexed_duplicate_detection_matches_exact_haversine`.

---

## 5. Test Results

- **Original test suite (`tests/test_core.py`):** **13/13 PASSED**
- **Prior security & API suite (`tests/test_security_and_api.py`):** **13/13 PASSED**
- **New remediation suite (`tests/test_remediation.py`):** **14/14 PASSED**
- **Total automated tests:** **40/40 PASSED** (`2.010s`, 0 failures, 0 errors)
- **Simulation (`py simulate.py`):** **PASSED** (`24/24` attributed events, `1/1` exceptions followed up, `0` notes-only, `0` silently closed cases)
- **Frontend JS syntax (`node --check static/app.js`):** **PASSED**

---

## 6. Packaging Verification

- Built artifact: `dist/resqnet-release.zip` (`52,122` bytes, `17` files)
- SHA-256: `c1d7cb47480b8506f05449dca89f9bad7e5689d6649952133327f6918f0e27d3`
- Hygiene check: **PASSED** (zero `.git/`, `__pycache__/`, `*.pyc`, `*.db`, `.env*`, or logs inside archive)

---

## 7. Remaining Risks

- **Single-process in-memory stores:** `SessionStore`, `RateLimiter`, and `IdempotencyCache` are in-memory; multi-instance deployments require a shared store (e.g., Redis) and reverse-proxy trusted-IP integration.
- **TLS / HTTPS:** Terminate TLS at a reverse proxy (Nginx/Caddy) and set `RESQNET_COOKIE_SECURE=1` before exposing over any network beyond `127.0.0.1`.
- **Witness status token in query string (`?token=`):** Mitigated with `Referrer-Policy: no-referrer` and `Cache-Control: no-store`; production should move to header/cookie tokens.
- **Identity provider:** Ephemeral startup passcodes are suitable for controlled demos/tabletops; replace with OAuth2/OIDC + MFA before production use.

---

## 8. Release Recommendation

**SAFE FOR CONTROLLED EXTERNAL TESTING** *(when deployed behind TLS with `RESQNET_COOKIE_SECURE=1`, explicit `RESQNET_*_PASS` environment variables, and documented pilot governance).*
