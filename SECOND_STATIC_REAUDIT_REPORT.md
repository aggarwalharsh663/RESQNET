# RESQNET PoC — Second Independent Static Security Reaudit Report

**Audit Date:** 2026-12-20  
**Scope:** Independent source-code reaudit of `resqnet/core.py`, `server.py`, `simulate.py`, `static/index.html`, `static/style.css`, `static/app.js`, `start.bat`, `build_release.py`, `README.md`, and `tests/`.

---

## Finding-by-Finding Verification Table

| ID | Severity | Original Issue | Root Cause | Affected Files | Fix Implemented | Verification & Evidence | Remaining Risk | Status |
|---|---|---|---|---|---|---|---|---|
| **SR-01** | **Critical** | Shared role passcodes enabled identity impersonation (`SIM-07` ↔ `SIM-03`, facility ↔ facility) | `PASSCODES` mapped role → single passcode | `resqnet/core.py`, `server.py`, `static/app.js` | Removed shared role map; added `accounts` table with per-account salted **PBKDF2-HMAC-SHA256** (`260,000` iterations), unique CSPRNG/env passcodes, anti-enumeration dummy hash, lockout (`5` fails → `300s`), `logout-all`, and `change-password`. | `tests/test_identity_auth.py` (7/7 passed) | No external IdP/MFA; in-memory `SessionStore` is single-process. | **FIXED AND VERIFIED** |
| **SR-02** | **Critical** | Idempotency keys not bound to caller or request payload; witness tokens could leak on replay | In-memory cache keyed loosely and stored raw `token` | `resqnet/core.py`, `server.py` | Replaced with SQLite `idempotency_keys` (`PRIMARY KEY (scope, owner_id, idem_key)`) + canonical SHA-256 `request_fingerprint()` + `in_progress` reservation + `abort` on failure; strips `token`/`witness_token` on storage and replay. | `tests/test_idempotency_security.py` (9/9 passed, incl. 6-thread race) | Anonymous report scoping hashes caller IP (shared NAT could collide only if clients also pick the exact same key and payload). | **FIXED AND VERIFIED** |
| **SR-03** | **High** | Unbounded `metrics()`, responder views, and facility views | Full-table loads in `metrics()` and missing `LIMIT`/`OFFSET` on `/api/tasks`, `/api/handoffs` | `resqnet/core.py`, `server.py`, `static/app.js` | Rewrote `metrics()` with SQL aggregations (`COUNT`/`AVG`/`WITH`/`EXISTS`) + optional `?since_hours=`; added bounded pagination (`1..200`), filtering, allowlisted sorting with stable `id` tie-breaker, and 3 composite indexes. | `tests/test_perf_and_pagination.py` (4/4 passed + `EXPLAIN QUERY PLAN`); `N=10,000`: `3,050 ms / 31.1 MB` → **`18.37 ms / 0.0048 MB`**. | SQLite remains single-node; very large multi-million-row deployments need PostgreSQL + materialized stats. | **FIXED AND VERIFIED** |
| **SR-04** | **High** | Review checks allowed before `start_review` or after approval | `_note()` lacked `UNDER_REVIEW` state check | `resqnet/core.py`, `static/app.js` | Enforced `st == UNDER_REVIEW` server-side for `verify_callback`, `confirm_location`, `check_duplicates`; mirrored button gating in UI. | `tests/test_workflow_integrity.py` (`test_checks_before_start_review_rejected`, `test_checks_after_approval_rejected`) | None identified. | **FIXED AND VERIFIED** |
| **SR-05** | **Critical** | TOCTOU: duplicate arriving after `check_duplicates` did not block `approve` | `approve` checked only boolean `duplicates_checked` | `resqnet/core.py` | Added `acknowledged_dups` snapshot on `cases`; `approve` re-runs `possible_duplicates()` inside `BEGIN IMMEDIATE` and raises `409 Conflict` on any unacknowledged candidate. | `tests/test_workflow_integrity.py` (`test_duplicate_arriving_after_check_blocks_approve`, `test_concurrent_duplicate_and_approve_is_serialized`) | None identified. | **FIXED AND VERIFIED** |
| **SR-06** | **High** | Reassignment reset `task_sent` accept timer without a reason | `send_task` unconditionally overwrote `responder` and `task_sent` | `resqnet/core.py`, `static/app.js` | Reassignments (`prev_resp` already set) require non-empty `reason` and log `reassigned <prev> -> <new> (accept timer reset): <reason>`. `STALLED` still requires prior `escalate`. | `tests/test_workflow_integrity.py` (`test_reassignment_requires_reason_and_logs_previous_and_new_assignee`) | None identified. | **FIXED AND VERIFIED** |
| **SR-07** | **High** | Timeout worker could overwrite freshly re-sent task or responder update | `_system_stall()` issued unconditional `UPDATE ... WHERE id=?` | `resqnet/core.py` | Replaced with version-aware conditional atomic `apply_timeout_candidate()` & `apply_ack_overdue_candidate()` checking `state`, `version`, exact qualifying timestamp, deadline, and `rowcount == 1`. | `tests/test_timeout_races.py` (5/5 deterministic tests passed, incl. 4-worker race) | Single-process timer thread; distributed deployments need a lease/leader lock. | **FIXED AND VERIFIED** |
| **SR-08** | **High** | Incomplete landmark/context redaction & witness tokens in URLs (`?token=`) | `facility_view()` skipped `landmark`; exports kept full coords; query-string witness tokens | `resqnet/core.py`, `server.py`, `static/app.js` | Added Unicode `NFKC` + zero-width-stripping `redact_sensitive()` (email, phone, PAN/Aadhaar, address markers) applied to `landmark`, `context`, and `reason` across `facility_view()` and `export()`; coarsened exported coords to 3 decimals; rejected `?token=` (`400`) and added `POST /api/reports/<id>/status` with `X-Witness-Token` header. | `tests/test_privacy_hardening.py` (3/3 passed) + `test_security_and_api.py` | Regex redaction is defense-in-depth, not complete clinical/PII DLP. | **FIXED AND VERIFIED** |
| **SR-09** | **Medium** | Outdated `README.md` (old demo tokens, `?token=`, `13` tests) | Documentation lagged behind security remediations | `README.md` | Rewrote `README.md` to match current architecture, env vars, individual accounts, URL-free witness tokens, pagination, idempotency, privacy, packaging, and `73` verified tests. | Grep check confirmed zero obsolete tokens or `?token=` references in `README.md`, `server.py`, `core.py`, `app.js`, `index.html`. | Keep docs in sync with future changes. | **FIXED AND VERIFIED** |

---

## Historical Test Summary (At Initial Second Reaudit — 2026-12-20)

- **Command:** `py -m unittest discover -s tests -t .`
- **Total tests:** **`73`** (historical snapshot; see Addendum below for current verified suite)
- **Passed:** **`73`**
- **Failed:** **`0`**
- **Errors:** **`0`**
- **Skipped:** **`0`**
- **Duration:** `10.569s`
- **Additional checks:**
  - `py simulate.py` → **PASS** (`simulate.py OK`)
  - `node --check static/app.js` → **PASS** (`app.js syntax OK`)
  - `py build_release.py` → **PASS** (`dist/resqnet-release.zip`, `72,096` bytes, `23` files, SHA-256 `6d845568a215b172c8ec6eefbc23a394bf009aa35fe556834808528cf5702fec`, zero `.git`/`__pycache__`/`.pyc`/`.env`/`.db` entries)

---

## Post-Reaudit Remediation Addendum & Current Verified Baseline (2026-12-20)

All subsequent findings discovered after the 73-test snapshot have been remediated and verified in the current test suite without rewriting the historical findings above:

| ID | Issue | Remediation | Test Evidence | Status |
|---|---|---|---|---|
| **PR-01** | `RESQNET_PASS_*` changes did not rotate persistent DB passwords | Added `password_version` / `credential_source`, drift warnings, `RESQNET_ROTATE_PASSWORDS=1`, standalone `rotate_password.py` CLI, and live session invalidation | `tests/test_password_rotation.py` (8/8 passed) | **Fixed and regression-tested** |
| **PR-02** | `must_change_password` not enforced server-side | Added centralized `PasswordChangeRequiredError` (`403 code: "password_change_required"`) in `Handler._who()` reading live DB state; updated `static/app.js` | `tests/test_must_change_password.py` (5/5 passed) | **Fixed and regression-tested** |
| **PR-03** | Idempotency completion not crash-atomic with business actions | Added single-transaction `submit_report_idempotent()` & `act_idempotent()` committing business mutation + completed replay row together | `tests/test_atomic_idempotency.py` (6/6 passed, incl. failure injection & 6-thread race) | **Fixed and regression-tested** |
| **PR-04** | Generic `"operator"` ownership & hardcoded `"Operator 02"` in UI | Added `owner_account_id`, safe legacy migration (`legacy_unknown` when unattributable), `reassign_owner` action, removed hardcoded UI names | `tests/test_operator_ownership.py` (4/4 passed) | **Fixed and regression-tested** |
| **PR-05** | Missing closure reason & overly broad escalate/note states | Required `close` & `note` reasons (`1–500` chars, oversized rejected), added centralized `NOTE_ALLOWED_STATES`, updated UI modal/disabling | `tests/test_closure_and_state_policy.py` (4/4 passed) | **Fixed and regression-tested** |
| **PR-06** | Facility summary reassignment could reset timer without reason | Required reason on facility reassignment, preserved original `facility_summaries` row & `original_summary_sent`, tracked dual `avg_ack_latency_s` / `avg_orig_ack_latency_s` | `tests/test_facility_reassignment.py` (2/2 passed) | **Fixed and regression-tested** |
| **PR-07** | Plaintext witness tokens in DB & `404`/`403` existence oracle | Stored case-bound `sha256:` token hash + expiry/revocation, migrated legacy tokens, closed oracle (`403` uniform response), expanded `redact_sensitive()` | `tests/test_witness_token_and_privacy.py` (6/6 passed) | **Fixed and regression-tested** |
| **PR-08** | In-memory single-process `SessionStore` & `RateLimiter` | Replaced with bounded indexed SQLite WAL `sessions` (`MAX_SESSIONS=10,000`, hashed tokens, idle/abs expiry) & `rate_limits` (`MAX_RATE_LIMIT_KEYS=20,000`, fail-closed) + `RESQNET_TRUSTED_PROXIES` | `tests/test_durable_sessions_and_ratelimits.py` (4/4 passed) | **Fixed and regression-tested** |
| **PR-09** | Responder & facility UI hardcoded `offset=0` with no pagers | Added `#taskPager` & `#handoffPager`, dynamic `taskOffset`/`handoffOffset`, `Page X of Y`, and stale-response sequence guards | `tests/test_responder_facility_pagination.py` (2/2 passed) | **Fixed and regression-tested** |

### Current Verified Test Suite Execution (2026-12-20)

- **Framework:** Python `unittest` (no skipped/excluded modules; all 24 `tests/test_*.py` files discovered)
- **Command:** `py -m unittest discover -s tests -t .`
- **Discovered / Executed:** **`140`**
- **Passed:** **`140`**
- **Failed / Errors / Skipped:** **`0 / 0 / 0`**
- **Runtime:** `43.450s`
- **Additional checks:**
  - `py simulate.py` → **PASS** (`2/2` completeness, `120.0s` review, `60.0s` ack, `60.0s` orig ack, `24/24` attributed, `1/1` exceptions followed up, `0` silently closed)
  - `node --check static/app.js` → **PASS** (`app.js syntax: OK`)
  - `py build_release.py` → **PASS** (`dist/resqnet-release.zip`, `113,150` bytes, `39` files, SHA-256 `ba43fe4528c41b5423ca4f623bf9fc0890fc9363683ac50a818eaf534d591dab`, hygiene check PASSED)

### Remaining Residual Limitations
- **Requires deployment-level verification:** TLS termination (`RESQNET_COOKIE_SECURE=1`), `RESQNET_TRUSTED_PROXIES` config, database encryption at rest (for `callback` numbers), and external IdP/MFA replacement before any live pilot.
- **Single-host SQLite WAL:** Multi-node horizontal scaling requires Redis/PostgreSQL.
- **Regex redaction:** Defense-in-depth only; can miss novel phrasing or over-redact 8+ digit hex substrings (observed in `simulate.py` on a random `SUM-...` ID).

## 2. Security Summary

- **Critical open:** `0`
- **High open:** `0`
- **Medium/Low residual PoC scope items:** Single-process in-memory `SessionStore`/`RateLimiter`, no built-in TLS termination, no external IdP/MFA, and regex-based free-text redaction limitations (all explicitly documented).

## 3. Performance Summary

- **Duplicate detection (`200` queries at `N=5,000`):** `138.82 ms` indexed vs `1,542.64 ms` naive (**11.1× speedup**).
- **SQL-aggregated `metrics()`:**
  - `N=1,000` (2k events): `293.35 ms / 3.10 MB` → **`9.94 ms / 0.0053 MB`** (**29.5× faster, 585× less memory**)
  - `N=10,000` (20k events): `3,050.43 ms / 31.07 MB` → **`18.37 ms / 0.0048 MB`** (**166.1× faster, 6,473× less memory**)
  - `N=50,000` (100k events): **`98.82 ms / 0.0048 MB`** (constant Python memory)
- **Indexes:** Verified via `EXPLAIN QUERY PLAN` for responder and facility paginated views.

## 4. Privacy Summary

- Witness tokens are **never** accepted in URL query strings (`400`), never stored in `idempotency_keys`, never returned on idempotent replay, and never exposed in `/api/cases` or `/api/export`.
- Facility payloads omit raw callback numbers and redact both `landmark` and `context` server-side.
- Exports use an explicit allowlist, mask callbacks, redact `landmark`/`context`/`reason`, and coarsen coordinates to 3 decimals.

## 5. Remaining Vulnerabilities / Limitations (Honest Scope)

1. **No external IdP / MFA / password-reset workflow** — local PBKDF2 accounts are appropriate for controlled tabletops/sandboxes, not full production healthcare operations.
2. **In-memory `SessionStore` and `RateLimiter`** — not shared across multiple server workers/containers; deploy Redis (or equivalent) before horizontal scaling.
3. **No built-in TLS** — must run behind an HTTPS reverse proxy with `RESQNET_COOKIE_SECURE=1` outside `127.0.0.1`.
4. **Regex redaction is incomplete by nature** — arbitrary natural-language PII or clinical details require organizational policy and human review, not regex alone.

## 6. Release Recommendation

**`SAFE FOR CONTROLLED EXTERNAL TESTING`** *(when deployed behind a TLS reverse proxy with `RESQNET_COOKIE_SECURE=1` and explicit `RESQNET_PASS_*` environment variables).*
