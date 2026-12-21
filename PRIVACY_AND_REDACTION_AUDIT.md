# RESQNET PoC — Privacy and Redaction Audit

**Audit Date:** 2026-12-20  
**Scope:** Sensitive data classification, data-flow tracing, centralized redaction (`redact_sensitive()`, `redact_nested()`), role-based field allowlists, and secondary leakage controls across `resqnet/core.py`, `server.py`, `static/app.js`, and `tests/`.

> **Important Distinction:** Technical redaction and field allowlisting reduce accidental exposure in this synthetic PoC, but passing automated redaction tests does **not** establish formal legal or regulatory compliance (e.g., DPDP Act, HIPAA, or emergency-service statutory requirements).

---

## 1. Sensitive Data Classification Inventory

| Category | Examples | Classification | Primary Protection | Defense-in-Depth |
|---|---|---|---|---|
| **Secrets & Auth** | Passwords, session tokens, witness bearer tokens, CSRF tokens | Critical Secret | PBKDF2-HMAC-SHA256 (`260k` iter), domain-separated `sha256:` digests in SQLite | Never logged, never stored in idempotency cache, stripped from all API/export responses |
| **Personal Identifiers (PII)** | Callback numbers, patient/caller/driver names, emails, DOBs, PAN/Aadhaar, home addresses | High PII | Role-based allowlists (`callback` excluded from `facility_view`, masked in `export()`) | `redact_sensitive()` on `landmark`, `context`, and `reason` |
| **Clinical Information** | Diagnoses, conditions, symptoms, medications, vitals (`BP`, `SpO2`), pregnancy, allergies | High Sensitive (Health) | Explicit field allowlisting; raw notes restricted to pre-acknowledgement operator workflow | `REDACT_CLINICAL_RE` in `redact_sensitive()` |
| **Transport Identifiers** | Vehicle registration plates (`TN 09 AB 1234`, `MH12DE1433`, etc.), labeled plate/reg values | Medium-High PII | Excluded from facility structured summary fields | `REDACT_VEHICLE_RE` in `redact_sensitive()` |
| **Location Metadata** | Exact lat/lon, landmark text | Medium-High | Export coordinates coarsened to 3 decimals (`~110 m`) | `REDACT_ADDR_RE` on free-text landmarks |

---

## 2. Data-Flow Map

1. **Ingress (`POST /api/reports`, `POST /api/cases/<id>/actions`):** Strict field allowlists, strict numeric validation (rejects booleans/NaN/Inf), length bounds, `Content-Type: application/json`, `10 KB` body limit.
2. **Storage (`SQLite WAL`):** Original operational fields (`callback`, `landmark`, `context`) preserved for authorized operator callbacks; `witness_token` and `sessions.token_hash` stored only as case/domain-bound `sha256:` digests.
3. **Role-Scoped Views:**
   - **Witness (`POST /api/reports/<id>/status`):** Returns only `{ id, state, message }`. Oracle-free `403` for missing/invalid/expired/revoked tokens.
   - **Responder (`GET /api/tasks`):** Scoped strictly to assigned `responder`. Token metadata stripped.
   - **Facility (`GET /api/handoffs`):** `callback` excluded; `landmark` and `context` passed through `redact_sensitive()`.
   - **Operator (`GET /api/cases`, `GET /api/audit`):** Token metadata stripped; full authorized operational view.
4. **Exports (`GET /api/export`):** Explicit allowlist; `callback_masked`, coarsened coordinates (`3` decimals), and `redact_sensitive()` on `landmark`, `context`, and `reason`.
5. **Logs & Errors:** No passwords, hashes, bearer tokens, or raw exceptions printed or returned (`500` returns generic `"Internal server error"`).

---

## 3. Centralized Redaction Rules

Implemented in `resqnet/core.py`:
- **Unicode normalization:** `NFKC` + zero-width character stripping (`ZERO_WIDTH_RE`).
- **False-positive protection:** Preserves synthetic `SUM-[0-9a-f]{12}` summary IDs before running phone-number matching (fixing the `SUM-f[redacted-phone]c6b` false positive observed earlier in `simulate.py`).
- **Identifiers redacted:** emails, PAN, Aadhaar-like 12-digit numbers, DOB labels, phone numbers (`>=8` digits and labeled `call me`/`callback`/`whatsapp`/`tel`), vehicle registration plates, labeled names (`patient:`, `victim:`, `caller:`, `driver:`, `name is`) and honorific names (`Mr`/`Mrs`/`Ms`/`Dr`/`Shri`/`Smt`/`Kumari`), clinical terms & `diagnosed with`/`history of`/`allergic to`/`prescribed` clauses, and address markers (`flat`/`house`/`door`/`apt`/`street`/`road`/`lane`/`block`/`sector`).
- **Nested object safety:** `redact_nested()` recursively redacts strings in dicts/lists without mutating the source object.
- **Null/missing safety:** `redact_sensitive(None)` safely returns `""`.

---

## 4. Test Coverage

Covered by `tests/test_privacy_hardening.py`, `tests/test_witness_token_and_privacy.py`, and `tests/test_privacy_comprehensive.py` (using **synthetic data only**):
- Patient names (labeled, honorific, uppercase/lowercase, Indian multi-part names).
- Clinical details (diagnoses, diabetes, insulin, fracture, BP, SpO2, pregnancy, allergies).
- Vehicle registration numbers (`TN 09 AB 1234`, `MH-12-DE-1433`, `DL1CAA1234`, labeled `plate:`).
- DOB, email, PAN, Aadhaar, international & labeled phones, address markers.
- `SUM-<12 hex>` false-positive regression check (summary ID preserved intact).
- Nested dict/list redaction without mutating input.
- Original database record integrity preserved for authorized operators.

---

## 5. Role-Based Field Authorization Matrix

| Field | Witness | Responder | Facility | Operator | Export |
|---|---|---|---|---|---|
| `id`, `state` | Own case only | Assigned tasks | Assigned summaries | All | Allowlisted |
| `callback` | N/A | Assigned tasks | **Excluded** | Authorized decrypted | `[REDACTED]` |
| `callback_hmac` | Never | Never | Never | Never | Never |
| `witness_token` (hash/exp/revoked) | Never | Never | Never | Never | Never |
| `landmark`, `context` | Never | Assigned tasks | **Redacted** | Original authorized | **Redacted** |
| `lat`, `lon` | Never | Assigned tasks | Exact omitted | Original authorized | Coarsened (`3` dec) |

## 6. Known Limitations, False Positives & False Negatives

- **Contextual unlabelled-name heuristic (`REDACT_CONTEXTUAL_NAME_RE`):** Redacts 2–3 word capitalized phrases directly before personal/clinical predicates (e.g., `"Ravi Kumar is diabetic"` → `"[redacted-name] is [redacted-clinical]"`) while skipping common road/place/facility/status words (`Outer Ring`, `City Hospital`, `Main Road`, `vehicle on fire`).
- **False negatives (inherent to pattern matching):** Standalone unlabelled names without a predicate, lowercase unlabelled names, typos, regional scripts, or novel clinical shorthand can still pass through unredacted.
- **False positives:** Uncommon capitalized place or landmark names directly followed by words like `"is"` or `"was"` may be masked as `[redacted-name]`.
- **Encrypted `callback` at rest:** Stored using vetted PyCA `cryptography==51.0.1` **AES-256-GCM** (`v2:aes256gcm:<key_id>:...`) with versioned `callback_hmac` blind indexes and resumable key rotation (`rotate_keys.py`) when `RESQNET_DATA_KEY` / `RESQNET_DATA_KEYS` is set.
- **Not legally certified:** Technical redaction and encryption are defense-in-depth; formal DPDP/HIPAA/emergency-services review is required prior to any live pilot.
