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

---

## 5. Post-`f970ce5` Hardening & Verification Addendum (2026-12-21)

Preserving the historical `84a9880` → `f970ce5` baseline (`182/182` tests) above, the following follow-up fixes and verifications were completed after `f970ce5`:

| Item | Change | Verification | Status |
|---|---|---|---|
| **Dependency docs & clean install** | Replaced outdated stdlib-only claims in `README.md`, `server.py`, `resqnet/core.py`, `start.bat` (startup check), and `DEMO_VIDEO_PRODUCTION_GUIDE.md` with accurate `cryptography==51.0.1` (`requirements.txt`) requirements | Clean `py -m venv` install + AEAD round-trip (`cryptography==51.0.1`, `cffi==2.1.1`, `pycparser==3.12`) | **Fixed and dynamically verified** |
| **Adversarial keyring hardening** | Added `parse_keyring_json()` (rejects duplicate JSON `key_id`s, `>16 KB`, bad types), strict `KEY_ID_RE` (no whitespace collision/Unicode), and `MIN_DATA_PASSPHRASE_LEN = 16` | `tests/test_keyring_adversarial.py` (5/5 passed) | **Fixed and dynamically verified** |
| **Redaction precision** | Fixed `REDACT_ADDR_RE` (`Outer Ring Road crash`, `Road accident reported`, `Hospital Road traffic blocked`) and `_redact_name_match()` (`Patient is unconscious` → `Patient is [redacted-clinical]`) | `tests/test_redaction_precision.py` + privacy corpus (11/11 in `0.435s`) | **Fixed and dynamically verified** |
| **Proxy hop & startup validation** | Added `_parse_trusted_proxy_hops()` (`0..16`, requires `RESQNET_TRUSTED_PROXIES` when `>0`) and tightened `deploy/nginx.conf.example` (`HOST=127.0.0.1`, clears `X-Forwarded-Host`/`X-Forwarded-Port`/`X-Real-IP`/`Forwarded`) | `tests/test_client_ip_hardening.py` + `test_security_reaudit_fixes.py` (8/8 in `0.274s`) | **Fixed and dynamically verified** *(edge proxy sanitization remains deployment-dependent)* |
| **SQLite WAL & integrity check** | Live validation of `sanitize_storage()` / `sanitize_db.py` on seeded legacy plaintext DB | `journal_mode=wal`, `secure_delete=1`, `wal_checkpoint=(0,0,0)`, `integrity_check=ok`, `fk_errors=0`, zero plaintext bytes in DB/WAL | **Fixed and dynamically verified** *(SSD/snapshot erasure remains accepted limitation)* |
| **Deployment security preflight** | Added standalone `preflight.py` (fails closed on missing/wrong keys, insecure cookies, `:memory:` DB, `RESQNET_FAST=1`, `RESQNET_ROTATE_PASSWORDS=1`, bad proxy config) | `tests/test_preflight.py` (3/3 passed) | **Fixed and regression-tested** |
| **Reproducible release archive** | Verified 2 consecutive `build_release.py` builds | `byte_identical=True`, `58` files, `153,466` bytes, SHA-256 `cc4faa97c0bb87f72c56eb6eaa1c87001c3c8a1d37600f06faa64780a59b154b`, zero forbidden/secret hits | **Fixed and dynamically verified** |

### Updated Verified Test Suite (2026-12-21)
- **Command:** `py -m unittest discover -s tests -t .`
- **Discovered / Executed / Passed:** **`192 / 192 / 192`** (`39` test modules)
- **Failed / Errors / Skipped:** **`0 / 0 / 0`**
- **Runtime:** **`65.594s`**
- **Release status:** Remains **Suitable only for controlled synthetic-data testing** (not certified production-ready without verified TLS, reverse-proxy sanitization, secret-manager/KMS keyring, IdP/MFA, encrypted backup rotation, and multi-host storage).
