# RESQNET: Proof of Concept

**Intelligent crash response & emergency care network**  
Road safety innovation, Theme 03: Emergency care that saves crash victims  
Team: Harikeerth S · Kaavy Agarwal · Harsh Aggarwal (IIT Madras Hackathon)

> **Simulation only.** All data is synthetic. This prototype never contacts 112, an ambulance or a hospital.  
> It complements ERSS 112. It does not diagnose, triage patients or dispatch anyone by itself.

RESQNET is a human-led coordination layer for road-crash response. One structured incident record is shared by four
authorised roles (**witness**, **operator**, **responder**, **receiving facility**). Every state change has a named owner,
a timestamp, a version check and an immutable audit entry. Exceptions return to a human operator. The hand-off ends
with an explicit acknowledgement from the receiving facility.

---

## 1. Quick Start (Python 3.9+ + `cryptography==51.0.1`)

Requires **Python 3.9 or newer** and one pinned external Python package (`cryptography==51.0.1` in `requirements.txt`, used for vetted AES-256-GCM callback encryption and HKDF/PBKDF2 key derivation). No external database server or CDN is required.

```bash
python3 -m venv .venv
source .venv/bin/activate        # Windows PowerShell: .venv\Scripts\Activate.ps1
python3 -m pip install -r requirements.txt
```

*(Offline environments: pre-download wheels on a connected machine with `pip download -r requirements.txt -d wheelhouse`, then install with `pip install --no-index --find-links=wheelhouse -r requirements.txt`. Check security advisories before bumping the pinned version in `requirements.txt`.)*

### Windows one-click launch

Double-click **`start.bat`** (or run it from a terminal). It detects Python 3.9+, starts the server on `http://127.0.0.1:8000`, and opens your browser automatically.

For fast demo timers (`accept: 20 s`, `stale: 45 s`, `ack: 30 s`):

```bat
start.bat fast
```

### Manual launch (all platforms)

```bash
cd resqnet-poc
python3 server.py        # on Windows: py server.py or python server.py
```

By default the server binds to **`127.0.0.1:8000`**. On startup, if per-account password env vars are unset, it generates **unique ephemeral CSPRNG passcodes** for each account and prints them once to stdout.

### Environment variables

| Variable | Default | Purpose |
|---|---|---|
| `HOST` | `127.0.0.1` | Interface to bind (keep behind a TLS reverse proxy if non-local) |
| `PORT` | `8000` | HTTP port |
| `RESQNET_DB` | `:memory:` | SQLite file path (enables WAL mode when file-backed) |
| `RESQNET_FAST` | unset | Set to `1` for fast demo timers (`accept: 20s`, `stale: 45s`, `ack: 30s`) |
| `RESQNET_COOKIE_SECURE` | unset | Set to `1` when serving over HTTPS (adds `Secure` attribute to session cookies) |
| `RESQNET_SESSION_TTL_S` | `3600` | Server-side session lifetime in seconds |
| `RESQNET_PASS_OP_02` | ephemeral CSPRNG | Individual password for `Operator 02` (`op-02`) |
| `RESQNET_PASS_SIM_07` | ephemeral CSPRNG | Individual password for `SIM-07` (`resp-sim-07`) |
| `RESQNET_PASS_SIM_03` | ephemeral CSPRNG | Individual password for `SIM-03` (`resp-sim-03`) |
| `RESQNET_PASS_FAC_CITY` | ephemeral CSPRNG | Individual password for `City Hospital ED (simulated)` (`fac-city`) |
| `RESQNET_PASS_FAC_NORTH` | ephemeral CSPRNG | Individual password for `North Trauma Centre (simulated)` (`fac-north`) |

### Scripted simulation & tests

```bash
py simulate.py
py -m unittest discover -s tests -t .
```

*(On Linux/macOS, substitute `python3` for `py`.)*

Currently **192 automated tests** across 39 test modules cover core state-machine rules, individual per-account authentication & anti-impersonation, persistent password rotation, server-enforced `must_change_password`, real operator ownership & reassignment, mandatory closure reasons & state-based note/escalation policies, facility summary reassignment & dual timers, crash-atomic single-transaction idempotency, SQL-aggregated metrics & full frontend/backend pagination, TOCTOU duplicate gating, deterministic timeout races, hashed witness tokens & existence-oracle closure, hardened redaction, durable bounded SQLite sessions/rate limits (fail-closed capacity, no active eviction) & CIDR-validated trusted proxies, strict legacy session rejection, HTTP hardening, and clean release packaging.

### Clean release packaging

```bash
python3 build_release.py
```

Produces `dist/resqnet-release.zip` and `dist/resqnet-release.zip.sha256`, strictly excluding `.git/`, `__pycache__/`, `*.pyc`, `*.db`, `.env*`, logs, and editor caches.

---

## 2. Authentication, Sessions & Access Control

- **No hardcoded frontend tokens or shared role passcodes.**
- Every operator, responder, and facility account has a unique `account_id`, unique `actor`, and its own salted **PBKDF2-HMAC-SHA256** (`260,000` iterations) password hash in SQLite (`accounts` table).
- `POST /api/auth/login` authenticates strictly by `actor` + `passcode`. Caller-supplied `role` cannot select or override account identity. Unknown users, wrong passwords, role mismatches, and locked accounts return the identical `401 Invalid credentials` message (anti-enumeration with dummy PBKDF2 hash).
- **Brute-force protection:** Per-account lockout (`5` consecutive failures → `300 s` lock) plus per-IP rate limiting (`15` login attempts per `60 s`).
- **Sessions & CSRF:** Durable, bounded SQLite-backed `SessionStore` (`sessions` table, `MAX_SESSIONS=10,000`) stores only domain-separated SHA-256 token digests (`sha256:`), enforces both **idle expiry** (`RESQNET_SESSION_IDLE_TTL_S`, default `1800 s`) and **absolute expiry** (`RESQNET_SESSION_TTL_S`, default `3600 s`), and issues **`HttpOnly; SameSite=Strict`** cookies (`Secure` when `RESQNET_COOKIE_SECURE=1`). Cookie-authenticated state-changing requests require **`X-CSRF-Token`** and matching `Origin` header.
- **Password rotation & `must_change_password`:** Startup **never silently overwrites** existing passwords in a persistent DB; differing `RESQNET_PASS_*` values emit a secret-free drift warning unless `RESQNET_ROTATE_PASSWORDS=1` is set explicitly. Use `py rotate_password.py --db resqnet.db --account <id>` (interactive or `--password-env`) to rotate passwords administratively, bump `password_version`, record a secret-free audit row, and invalidate existing sessions immediately. Accounts with `must_change_password=1` are blocked **server-side** (`HTTP 403`, `code: "password_change_required"`) on all protected routes except `/api/auth/session`, `/api/auth/change-password`, `/api/auth/logout`, and `/api/auth/logout-all`.
- **Account-level revocation & rotation:** `POST /api/auth/logout` revokes the current session; `POST /api/auth/logout-all` revokes all active sessions for that `account_id`; `POST /api/auth/change-password` verifies the current password, rotates the salted hash, clears `must_change_password`, revokes all old sessions, and issues one fresh session.

---

## 3. Workflow, Concurrency & Safety Controls

```
RECEIVED -> UNDER_REVIEW -> COORDINATING -> ASSIGNED -> EN_ROUTE -> ARRIVED -> ACKNOWLEDGED -> CLOSED
                 |                ^   |          |           |           |
                 v                |   v          v           v           v
            UNREACHABLE ----------+ DECLINED / STALLED   (operator cancel w/ reason)
```

- **Pre-review check gate:** `verify_callback`, `confirm_location`, and `check_duplicates` are only accepted in `UNDER_REVIEW`.
- **TOCTOU duplicate revalidation:** `check_duplicates` records an `acknowledged_dups` snapshot. `approve` re-runs the indexed spatial/temporal duplicate query inside a `BEGIN IMMEDIATE` transaction and rejects with `409 Conflict` if any new unacknowledged duplicate appeared.
- **Optimistic concurrency:** Cases carry a monotonic `version`. Conflicting mutations return `409 Conflict`.
- **Reassignment & `STALLED` recovery:** Re-sending from `STALLED` requires a prior `escalate` event after the latest `stall` plus a reason. Reassigning any previously assigned task requires a reason and records `<prev> -> <new>` in the audit log.
- **Version-aware atomic timeouts:** Background and inline timeout checks use conditional SQL `UPDATE ... WHERE id=? AND state=? AND version=? AND <timestamp>=?` (`rowcount == 1`), so stale timers never overwrite freshly re-sent tasks or recent responder updates.
- **Real operator ownership & closure policy:** Cases store real authenticated `owner` and `owner_account_id` (anonymous reports start `unassigned`; legacy unattributable rows migrate to `legacy_unknown`). Reassigning ownership (`reassign_owner`), closing a case (`close`), adding notes (`note`), escalating (`escalate`), and reassigning a facility summary (`send_summary` to a new facility) all require a non-empty reason (`1–500` chars; oversized reasons rejected). Notes and escalations are restricted by centralized `NOTE_ALLOWED_STATES`. Facility summaries track dual metrics: `avg_ack_latency_s` (delivery-specific) and `avg_orig_ack_latency_s` (from original first summary delivery).
- **Idempotency:** Mutating endpoints (`/api/reports`, `/api/cases/<id>/actions`) accept `Idempotency-Key`, executed **crash-atomically inside one single `BEGIN IMMEDIATE` transaction** alongside the business action (`submit_report_idempotent()`, `act_idempotent()`), bound in SQLite (`idempotency_keys`) to `(scope, owner_id, idem_key)` + canonical SHA-256 request fingerprint. Payload mismatch returns `409 Conflict`. `token` / `witness_token` are never stored in idempotency records or returned on replay.
- **Immutable audit trail:** `events` has unique `event_id`, `correlation_id`, monotonic `seq`, and SQLite `BEFORE UPDATE` / `BEFORE DELETE` triggers blocking modification or deletion.
- **Substantive metrics:** `exceptions_followed_up` counts only substantive recovery actions (`escalate`, `send_task`, `cancel`, `close`) after the latest exception transition; trivial notes are tracked separately in `exception_notes_only`.

---

## 4. Privacy & Redaction

- **URL-free, hashed, oracle-free witness tokens:** Query-string `?token=` is **rejected (`400`)**. Witnesses check case status via `POST /api/reports/<id>/status` (or `GET /api/reports/<id>`) with the **`X-Witness-Token`** (or `Authorization: Witness <token>`) header. Only a case-bound SHA-256 digest (`sha256:`) is stored in SQLite, with 7-day expiry and revocation support. Nonexistent case IDs, wrong tokens, cross-case tokens, expired tokens, and revoked tokens all return the identical `403 Not authorised for this case` response.
- **Server-side redaction:** `redact_sensitive()` applies `NFKC` Unicode normalization and strips zero-width characters before redacting emails, phone numbers, PAN/Aadhaar-like IDs, and private address markers across `facility_view()` (`landmark` + `context`), `export()` (`landmark`, `context`, `reason`), and event reasons.
- **Redacted exports:** `GET /api/export` uses an explicit allowlist — no `witness_token`, masked callback numbers, coarsened coordinates (`3` decimals, `~110 m`).
- **Security headers:** Strict CSP (`script-src 'self'`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Permissions-Policy`, and `Cache-Control: no-store` on API responses.

*(Note: regex redaction is defense-in-depth, not a complete PII/clinical DLP solution.)*

---

## 5. API Summary

| Method | Path | Auth | Notes |
|---|---|---|---|
| GET | `/api/config` | public | Operators, responders, facilities, incident types, timers |
| POST | `/api/auth/login` | public | `{ actor, passcode }` → HttpOnly session cookie + CSRF token |
| GET | `/api/auth/session` | session | Current `{ account_id, role, actor, csrf_token, expires_at }` |
| POST | `/api/auth/logout` | session/cookie | Revokes current session (CSRF required for cookie) |
| POST | `/api/auth/logout-all` | session | Revokes all sessions for the current account |
| POST | `/api/auth/change-password` | session | Rotates password and revokes old sessions |
| POST | `/api/reports` | public | Creates case; supports `Idempotency-Key`; returns `{ id, token }` |
| POST | `/api/reports/<id>/status` | `X-Witness-Token` | Witness status check (no token in URL) |
| GET | `/api/cases` | operator | Paginated (`limit`, `offset`, `state`, `sort`) |
| GET | `/api/cases/<id>/events` | operator | Paginated case timeline |
| POST | `/api/cases/<id>/actions` | op / resp / fac | State transitions & notes; `expected_version` & `Idempotency-Key` |
| GET | `/api/tasks` | responder | Paginated, strictly scoped to signed-in responder |
| GET | `/api/handoffs` | facility | Paginated, redacted, strictly scoped to signed-in facility |
| GET | `/api/metrics` | operator | SQL-side aggregations; optional `?since_hours=1..8760` |
| GET | `/api/audit` | operator | Paginated audit log (`limit`, `offset`, `case_id`, `sort`) |
| GET | `/api/export` | operator | Redacted allowlist JSON export (`limit <= 1000`) |
| POST | `/api/demo/seed` | operator | Loads 2 synthetic Chennai ORR demo reports |

All endpoints enforce bounded, indexed SQLite-backed rate limits (`429` + `Retry-After`, `MAX_RATE_LIMIT_KEYS=20,000`, fail-closed on capacity exhaustion or store error without evicting active victim keys; honors `X-Forwarded-For` only from valid IPs/CIDRs in `RESQNET_TRUSTED_PROXIES` and rejects malformed forwarding chains), body-size limits (`10 KB`, `413`), JSON depth (`<= 16`), strict `Content-Type` (`415`), and unexpected-field rejection (`400`). Responder (`/api/tasks`), facility (`/api/handoffs`), operator (`/api/cases`), and audit (`/api/audit`) views all render accessible `Page X of Y` pagination controls with stale-response sequence guards.

---

## 6. Project Layout

```
resqnet-poc/
  start.bat                        Windows one-click launcher (`start.bat fast`)
  build_release.py                 Clean ZIP packager + SHA-256 checksum
  preflight.py                     Production deployment security preflight checker
  rotate_keys.py                   Callback AEAD key-rotation & blind-index migration CLI
  rotate_password.py               Explicit administrative password-rotation CLI
  sanitize_db.py                   WAL checkpoint, expiry prune & VACUUM maintenance CLI
  requirements.txt                 Pinned dependency (cryptography==51.0.1)
  server.py                        Hardened HTTP server + JSON API
  simulate.py                      Scripted synthetic run with simulated clock
  resqnet/core.py                  SQLite store, auth, sessions, rate limits, idempotency, state machine, metrics
  static/                          No-build SPA (index.html, app.js, style.css)
  tests/                           192 unit, security, API, perf & concurrency tests
  LICENSE                          MIT License
  .gitignore / .gitattributes      Repo hygiene & line-ending config
```

---

## 7. Known Limitations (Honest Scope)

- **Single-host SQLite WAL:** Durable SQLite WAL storage safely supports multiple processes sharing one local filesystem (`sessions`, `rate_limits`, `idempotency_keys`, `cases`, `events`), but is **not** a distributed multi-host store; horizontal multi-node deployments require Redis/PostgreSQL.
- **No built-in TLS or IdP/MFA:** Terminate TLS at a reverse proxy with `RESQNET_COOKIE_SECURE=1` and configure `RESQNET_TRUSTED_PROXIES` outside `127.0.0.1`. Replace local PBKDF2 accounts with OAuth2/OIDC + MFA before any live pilot.
- **Callback encryption at rest (AEAD):** When `RESQNET_DATA_KEY` is configured (required when `RESQNET_ENV=production`), `callback` numbers are encrypted in SQLite using vetted **PyCA `cryptography==51.0.1` AES-256-GCM** (`v2:aes256gcm:<key_id>:<nonce_b64>:<ct_tag_b64>`, with AAD binding and separated HKDF/PBKDF2 encryption vs. HMAC-SHA256 `callback_hmac` blind-index keys). Generate a 256-bit key with: `py -c "import secrets, base64; print('base64:' + base64.b64encode(secrets.token_bytes(32)).decode())"`. Legacy `enc1:` and plaintext rows auto-migrate to `v2:aes256gcm:` on startup. *(Using a vetted library is not a substitute for an independent formal cryptographic audit.)*
- **Regex redaction limits:** Free-text redaction is defense-in-depth and can both miss novel phrasing and over-redact unrelated digit runs (e.g., 8+ consecutive digits inside hex IDs).
- **Not legally certified:** Privacy, telecom, health-data, and emergency-service compliance must be reviewed with qualified stakeholders before any pilot.

**Demo Video / Resource:** https://drive.google.com/file/d/1ZZawuRcd3CK1d6I_DrOcxXYL3iG2IRcJ/view?usp=sharing
