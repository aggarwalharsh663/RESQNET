"""Production deployment security preflight checker for RESQNET PoC.

Verifies encryption keyring, cookie security, proxy topology, session TTLs,
disabled dev flags, and persistent SQLite DB readiness without printing secrets.

Usage:
  py preflight.py --production
  py preflight.py --production --db resqnet.db
"""
import argparse
import ipaddress
import os
import sys

from resqnet.core import RuleError, Store, derive_callback_keys, parse_keyring_json


def check_deployment_config(env=None, production=None, db_path=None):
    """Return (errors, warnings) lists for the given environment mapping."""
    cfg = dict(os.environ if env is None else env)
    is_prod = (
        cfg.get("RESQNET_ENV", "development").strip().lower() == "production"
        if production is None
        else bool(production)
    )
    errors = []
    warnings = []

    # 1. Encryption keyring
    raw_keys = cfg.get("RESQNET_DATA_KEYS", "").strip()
    raw_key = cfg.get("RESQNET_DATA_KEY", "").strip()
    active_kid = cfg.get("RESQNET_ACTIVE_KEY_ID", "").strip() or None
    keyring = None
    if raw_keys:
        try:
            keyring = parse_keyring_json(raw_keys)
            for kid, kval in keyring.items():
                derive_callback_keys(kval, key_id=kid)
            if active_kid and active_kid not in keyring:
                errors.append(f"RESQNET_ACTIVE_KEY_ID={active_kid!r} is not present in RESQNET_DATA_KEYS.")
        except Exception as exc:
            errors.append(f"Invalid RESQNET_DATA_KEYS: {exc}")
    elif raw_key:
        try:
            derive_callback_keys(raw_key, key_id=active_kid or "k1")
        except Exception as exc:
            errors.append(f"Invalid RESQNET_DATA_KEY: {exc}")
    elif is_prod:
        errors.append("Missing encryption key: set RESQNET_DATA_KEYS (preferred) or RESQNET_DATA_KEY.")
    else:
        warnings.append("RESQNET_DATA_KEY / RESQNET_DATA_KEYS not set; callbacks will be plaintext in dev mode.")

    # 2. Session cookie & TTLs
    cookie_secure = cfg.get("RESQNET_COOKIE_SECURE", "").strip() == "1"
    if is_prod and not cookie_secure:
        errors.append("RESQNET_COOKIE_SECURE must be '1' in production (requires TLS reverse proxy).")
    try:
        ttl = int(cfg.get("RESQNET_SESSION_TTL_S", "3600") or "3600")
        idle = int(cfg.get("RESQNET_SESSION_IDLE_TTL_S", "1800") or "1800")
        if ttl < 60 or ttl > 86400:
            errors.append("RESQNET_SESSION_TTL_S must be between 60 and 86400 seconds.")
        if idle < 60 or idle > ttl:
            errors.append("RESQNET_SESSION_IDLE_TTL_S must be between 60 and RESQNET_SESSION_TTL_S.")
    except ValueError:
        errors.append("Session TTL settings must be integers.")

    # 3. Network & trusted proxy config
    host = cfg.get("HOST", "127.0.0.1").strip()
    if is_prod and host not in ("127.0.0.1", "::1", "localhost"):
        warnings.append(f"HOST={host!r} binds beyond localhost; ensure firewall blocks direct untrusted access.")
    raw_proxies = cfg.get("RESQNET_TRUSTED_PROXIES", "").strip()
    valid_proxies = []
    if raw_proxies:
        for item in raw_proxies.split(","):
            s = item.strip()
            if not s:
                continue
            try:
                ipaddress.ip_network(s, strict=False)
                valid_proxies.append(s)
            except ValueError:
                errors.append(f"Invalid IP/CIDR entry in RESQNET_TRUSTED_PROXIES: {s!r}")
    try:
        hops = int((cfg.get("RESQNET_TRUSTED_PROXY_HOPS", "0") or "0").strip())
        if not (0 <= hops <= 16):
            errors.append("RESQNET_TRUSTED_PROXY_HOPS must be between 0 and 16.")
        if hops > 0 and not valid_proxies:
            errors.append("RESQNET_TRUSTED_PROXY_HOPS > 0 requires valid entries in RESQNET_TRUSTED_PROXIES.")
    except ValueError:
        errors.append("RESQNET_TRUSTED_PROXY_HOPS must be an integer between 0 and 16.")

    # 4. Unsafe dev flags in production
    if is_prod:
        if cfg.get("RESQNET_FAST", "").strip() == "1":
            errors.append("RESQNET_FAST=1 (demo timers) must not be enabled in production.")
        if cfg.get("RESQNET_ROTATE_PASSWORDS", "").strip() == "1":
            errors.append("RESQNET_ROTATE_PASSWORDS=1 must be unset after one-time password rotation.")

    # 5. Database path & live keyring check (never logs key material)
    target_db = db_path if db_path is not None else cfg.get("RESQNET_DB", ":memory:").strip()
    if is_prod and (not target_db or target_db == ":memory:"):
        errors.append("RESQNET_DB must point to a persistent file path in production (not ':memory:').")
    elif target_db and target_db != ":memory:" and os.path.isfile(target_db):
        if keyring or raw_key:
            try:
                s = Store(
                    target_db,
                    data_key=None if keyring else raw_key,
                    data_keys=keyring,
                    active_key_id=active_kid,
                )
                s.close()
            except RuleError as exc:
                errors.append(f"Database key validation failed: {exc}")

    # 6. Always remind operators of external deployment controls not provided by app code
    if is_prod:
        warnings.append("External controls required: TLS termination, sanitized XFF proxy, IdP/MFA, encrypted backups, and multi-host DB if scaling horizontally.")

    return errors, warnings


def main(argv=None):
    parser = argparse.ArgumentParser(description="Validate RESQNET deployment security configuration.")
    parser.add_argument("--production", action="store_true", help="Validate using strict production rules.")
    parser.add_argument("--db", default=None, help="Optional SQLite DB path to validate against the keyring.")
    args = parser.parse_args(argv)

    errors, warnings = check_deployment_config(production=True if args.production else None, db_path=args.db)
    for w in warnings:
        print(f"[WARN] {w}")
    for e in errors:
        print(f"[FAIL] {e}", file=sys.stderr)
    if errors:
        print(f"Preflight FAILED ({len(errors)} error(s), {len(warnings)} warning(s)).", file=sys.stderr)
        return 1
    print(f"Preflight PASSED (0 errors, {len(warnings)} warning(s)).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
