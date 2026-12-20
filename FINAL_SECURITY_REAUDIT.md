# RESQNET PoC — Final Independent Security Reaudit Report

**Reaudit Date:** 2026-12-20  
**Baseline Commit:** `9c43b4a` (140/140 tests)  
**Current Verified Suite:** **155/155 tests passing** (`22.966s`, 28 modules, 0 failed / 0 errors / 0 skipped)  
**Additional Verified Checks:**
- Independent adversarial probe script: **ALL PASSED**
- `py simulate.py`: **PASS** (`2/2` completeness, `120.0s` review, `60.0s` ack, `60.0s` orig ack, `24/24` attributed events, `1/1` exceptions followed up, `0` silently closed cases, `SUM-dffa06c72407` preserved intact)
- `node --check static/app.js`: **PASS** (`app.js syntax: OK`)
- `py -m py_compile server.py simulate.py rotate_password.py build_release.py resqnet/core.py`: **PASS** (`py_compile: OK`)
- `py build_release.py`: **PASS** (`dist/resqnet-release.zip`, `123,784` bytes, `43` files, SHA-256 `6f75bd6b5b9d1a5d8e6a16fea7fd726217dafbe595a1c86e5420eda90e3936f3`, hygiene check PASSED)

---

## 1. Finding-by-Finding Independent Verification

| # | Finding | Original Status | Fix Implemented | Regression Test | Dynamic Verification | Final Status |
|---|---|---|---|---|---|---|
| **1** | Legacy session with `password_version=None` bypassed disable & rotation checks | Reproducible (High/Critical) | `Handler._who()` unconditionally requires active `auth_state` and integer `password_version` matching DB; revokes & returns `401` otherwise | `tests/test_security_reaudit_fixes.py::test_legacy_session_with_none_password_version_rejected_and_revoked` | Live probe confirmed `AuthError` raised and session revoked | **VERIFIED FIXED** |
| **2** | Arbitrary/malformed `X-Forwarded-For` (`not-an-ip`) accepted | Reproducible (High) | Stdlib `ipaddress` parsing for single IPv4/IPv6 & CIDRs; rejects entire chain if any hop is malformed and falls back to verified peer IP | `tests/test_security_reaudit_fixes.py::test_xff_rejects_malformed_and_handles_ipv4_ipv6_and_cidr` | Live probe confirmed `not-an-ip` falls back to `10.0.0.10` | **VERIFIED FIXED** |
| **3** | Bounded session creation silently evicted oldest active session | Reproducible (Medium/High) | `Store.create_session()` prunes expired/idle rows and raises `SessionCapacityError` (`HTTP 503`) at capacity without evicting active sessions | `tests/test_security_reaudit_fixes.py::test_session_capacity_rejects_new_and_cleans_expired_without_evicting_active` | Live probe confirmed `SessionCapacityError` and active session retained | **VERIFIED FIXED** |
| **4** | Rate-limit key eviction allowed resetting victim limits | Reproducible (High) | `Store.check_rate_limit()` prunes only expired rows and fails closed (`RateLimitError`, `HTTP 429`) when full; never evicts active victim keys | `tests/test_security_reaudit_fixes.py::test_rate_limit_no_eviction_bypass_and_concurrent_atomicity` (incl. 8-thread race) | Live probe confirmed attacker rejected and victim remained blocked | **VERIFIED FIXED** |
| **5** | Same-facility summary resend reset ack timer without reason | Reproducible (High) | Same-facility resend requires non-empty reason, appends immutable `facility_summaries` & audit row, and preserves `cases.summary_sent` timer | `tests/test_workflow_reaudit_fixes.py::test_same_facility_resend_requires_reason_and_preserves_ack_timer` | Verified overdue flag fires at original `t0 + 301s` deadline | **VERIFIED FIXED** |
| **6** | Operational notes permitted after `ACKNOWLEDGED` | Reproducible (Medium) | Restricted `NOTE_ALLOWED_STATES["note"]` to `(set(MAIN_PATH) - {ACKNOWLEDGED}) | EXCEPTIONS` | `tests/test_workflow_reaudit_fixes.py::test_operational_notes_rejected_after_acknowledged` + `test_closure_and_state_policy.py` | Backend raises `RuleError` in `ACKNOWLEDGED`, `CLOSED`, `CANCELLED` | **VERIFIED FIXED** |
| **7** | `UNREACHABLE` resend allowed without escalation or reason | Reproducible (High) | Added `UNREACHABLE` to `(STALLED, DECLINED, UNREACHABLE)` escalation + reason gate in `send_task` | `tests/test_workflow_reaudit_fixes.py::test_unreachable_resend_requires_escalation_and_reason` | Verified unescalated & reasonless resends rejected; valid path succeeds | **VERIFIED FIXED** |
| **8** | Redaction left patient names, clinical details, and vehicle plates | Reproducible (High) | Added `REDACT_NAME_LABEL_RE`, `REDACT_TITLE_NAME_RE`, `REDACT_CLINICAL_RE`, `REDACT_VEHICLE_RE`, `REDACT_DOB_RE`, `SUM-<hex>` false-positive preservation, and `redact_nested()` | `tests/test_privacy_comprehensive.py` (6/6 passed) | Live probe confirmed name/clinical/plate redacted and `SUM-` ID preserved | **VERIFIED FIXED** |
| **9** | Export mixed newest cases with oldest unrelated events | Reproducible (High) | Wrapped `Store.export()` in a single `BEGIN` snapshot, scoped events to `WHERE case_id IN (...)`, deterministic `seq ASC`, and added `metadata` | `tests/test_export_consistency.py` (2/2 passed) | Live probe confirmed 100% of exported events belong to exported cases | **VERIFIED FIXED** |

---

## 2. Baseline Invariants Verified

All previously verified behaviors remained intact during adversarial testing:
- Initial anonymous report owner is `"unassigned"` (`owner_account_id == ""`).
- `Operator 01` claiming (`start_review`) records `owner == "Operator 01"`, `owner_account_id == "op-01"`.
- Closing a case without a reason is rejected (`RuleError`).
- Missing-case (`RQ-999999`) and wrong-token witness probes return the identical `403` error (`"Not authorised for this case"`).
- Witness tokens are stored as case-bound `sha256:` digests, never plaintext.
- `simulate.py` reports `avg_review_latency_s: 120.0`, `avg_ack_latency_s: 60.0`, `avg_orig_ack_latency_s: 60.0`, `attributed_events: 24/24`, `exceptions_followed_up: 1/1`, `silently_closed_cases: 0`.

---

## 3. Accepted / Deployment-Level Restrictions

| Restriction | Business Justification | Security Implications | Compensating Controls | Approval / Reconsideration |
|---|---|---|---|---|
| **Single-host SQLite WAL** | Zero-dependency PoC runs reliably on one host | Not a distributed multi-host store | Bounded capacity, fail-closed errors, atomic `BEGIN IMMEDIATE` transactions | Reconsider before multi-node horizontal scaling (migrate to Redis/PostgreSQL) |
| **Regex-based free-text redaction** | Deterministic defense-in-depth without external LLM/DLP API calls | Novel phrasing, typos, or unlabeled names can still bypass regex | Role-based field allowlists are primary access control; `callback` excluded from facility view | Required formal privacy/DLP review before real patient data |
| **Plaintext `callback` column at rest** | Operators require raw mobile numbers to place callbacks | Disk compromise exposes callback numbers | Access restricted to authenticated operators; masked in exports | Enable volume/column encryption before any live pilot |
| **No built-in TLS or IdP/MFA** | PoC targets controlled sandbox/hackathon testing | Plaintext transport if exposed directly outside `127.0.0.1` | `RESQNET_COOKIE_SECURE=1`, `RESQNET_TRUSTED_PROXIES`, PBKDF2 (`260k` iter), lockout | Terminate TLS at reverse proxy and integrate OIDC+MFA before public pilot |

---

## 4. Final Release Decision

**Decision:** **2. APPROVED WITH DOCUMENTED RESTRICTIONS**

**Evidence & Rationale:**
- All **9/9** dynamic reaudit findings are **VERIFIED FIXED** with targeted regression tests and live adversarial verification.
- Zero critical or high-severity findings remain open in the tested PoC codebase (`155/155` automated tests passing, clean release archive).
- Release is approved **strictly for controlled external testing with synthetic data only**, subject to the restrictions in Section 3 (reverse-proxy TLS with `RESQNET_COOKIE_SECURE=1`, explicit `RESQNET_TRUSTED_PROXIES`, single-host deployment, and no real patient/incident PII).
