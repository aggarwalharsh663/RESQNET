# RESQNET PoC — Independent Post-Remediation Security Reaudit

**Reaudit Date:** 2026-12-21  
**Baseline Commit:** `84a9880` (`84a9880dbac823260ff306799f1582aae81708db`, 160/160 tests)  
**Verified Working-Tree Suite:** **182/182 tests passing** (`27.850s`, 36 modules, 0 failed / 0 errors / 0 skipped)  
**Additional Verified Checks:**
- 8 live independent adversarial probes: **ALL PASSED**
- `py simulate.py`: **PASS** (`2/2` completeness, `120.0s` review, `60.0s` ack, `60.0s` orig ack, `24/24` attributed, `1/1` exceptions followed up, `0` silently closed)
- `py build_release.py`: **PASS** (`dist/resqnet-release.zip`, `147,201` bytes, `54` files, SHA-256 `7040e525685cb4b963dd7de721809dcb5e352d1a4c8b91e731bb8bc6c20b64a9`, zero `.git`/`__pycache__`/`.pyc`/`.env`/`.db` entries)

---

## 1. Remediated Findings Verification

| # | Area | Severity (Pre-Fix) | Affected Component | Reproduction & Actual Result (Post-Fix) | Exploitable? | Status |
|---|---|---|---|---|---|---|
| **1** | Plaintext `callback` in persisted `idempotency_keys.response_json` | High | `resqnet/core.py` (`_sanitize_idempotency_response`, `_migrate`) | Live probe inspected SQLite `response_json` after idempotent `start_review`: no `callback`, `callback_hmac`, `witness_token`, phone, name, clinical term, or plate; authorized `store.get(cid)` still decrypts `callback` | No | **FIXED & VERIFIED** |
| **2** | `Store.export()` masked encrypted ciphertext strings (`enc1:...`) | Medium | `resqnet/core.py` (`Store.export`, `mask_phone`) | Live probe confirmed `callback_masked == "[REDACTED]"` with zero `v2:aes256gcm:`, nonces, tags, `callback_hmac`, or plaintext | No | **FIXED & VERIFIED** |
| **3** | Home-grown `enc1:` cipher & single SHA-256 derivation | High | `resqnet/core.py`, `requirements.txt` (`cryptography==51.0.1`) | Replaced with vetted **PyCA `AESGCM` (AES-256-GCM)** (`v2:aes256gcm:<key_id>:<nonce_b64>:<ct_tag_b64>`), AAD bound to envelope header, HKDF/PBKDF2 key separation; tampered ciphertext/nonce/tag/AAD rejected | No | **FIXED & VERIFIED** |
| **4** | No key versioning, startup check, rotation, or blind-index continuity | High | `resqnet/core.py`, `server.py`, `rotate_keys.py` | `key_checks` rejects wrong keys & missing historical keys at startup; `k1`→`k2` rotation verified with dual blind-index lookup keeping 3-report/10-min rate limit active | No | **FIXED & VERIFIED** |
| **5** | Unlabelled names (`"Ravi Kumar is diabetic"`) visible in redaction | Medium | `resqnet/core.py` (`REDACT_CONTEXTUAL_NAME_RE`) | Live probe & `tests/test_unlabelled_name_privacy.py` verified `Ravi Kumar` and `diabetic` redacted while `Outer Ring Road`, `City Hospital`, and `vehicle on fire` remain intact | Defense-in-depth | **MITIGATED & VERIFIED** |
| **6** | Duplicate/excessive/spoofed `X-Forwarded-For` headers | Medium-High | `server.py` (`_client_ip`), `deploy/nginx.conf.example` | Combines duplicate headers, rejects chains `>16` hops / malformed / trailing commas, pins exact hop count via `RESQNET_TRUSTED_PROXY_HOPS`, ignores `X-Real-IP`/`Forwarded` | No (when proxy configured) | **FIXED & VERIFIED** |
| **7** | Residual plaintext in SQLite WAL / freelist pages | Medium | `resqnet/core.py` (`PRAGMA secure_delete=ON`, `sanitize_storage`), `sanitize_db.py` | Live probe ran migration + `sanitize_storage()` and verified raw SQLite file bytes contain zero instances of the migrated plaintext phone number | Reduced | **MITIGATED & VERIFIED** |

---

## 2. Test Execution Summary

- **Discovered / Executed:** `182` (`36` modules under `tests/`)
- **Passed / Failed / Errors / Skipped:** `182 / 0 / 0 / 0`
- **Runtime:** `27.850s`
- **Adversarial probes:** `8 / 8 PASSED`
- **Baseline commit before today's fixes:** `84a9880` (changes currently local and uncommitted)

---

## 3. Residual Limitations & Deployment Requirements

- **Heuristic/regex redaction:** Defense-in-depth only; standalone unlabelled names without predicates, lowercase unlabelled names, regional scripts, and uncommon phrasing can bypass patterns.
- **Forensic erasure:** `PRAGMA secure_delete=ON`, `wal_checkpoint(TRUNCATE)`, and `VACUUM` do not guarantee erasure on SSD wear-leveling blocks, CoW filesystems, OS snapshots, or historical backups.
- **External infrastructure required before live data:** Reverse-proxy TLS (`RESQNET_COOKIE_SECURE=1`), sanitized XFF ([deploy/nginx.conf.example](file:///c:/Users/HARSH%20AGGARWAL/OneDrive/Desktop/resqnet-poc/deploy/nginx.conf.example)), secret-manager-backed `RESQNET_DATA_KEYS`, external IdP/MFA, and Redis/PostgreSQL for multi-host scaling.
- **No formal third-party cryptographic or legal audit** has been performed.

---

## 4. Release Assessment

**Assessment:** **Suitable only for controlled synthetic-data testing** (and requires formal security/privacy review plus verified deployment controls before any live-data use).

All 7 targeted remediation items pass automated regression tests and independent live probes; remaining items are inherent deployment, forensic, and regulatory boundaries outside application code.
