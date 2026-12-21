"""Administrative CLI to rotate RESQNET callback AEAD encryption keys and blind indexes.

Example:
  $env:RESQNET_DATA_KEYS = '{"k1":"base64:...","k2":"base64:..."}'
  py rotate_keys.py --db resqnet.db --keys-env RESQNET_DATA_KEYS --active-key-id k2 --actor ops-admin
"""
import argparse
import json
import os
import sys

from resqnet.core import RuleError, Store


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Rotate callback AES-256-GCM encryption keys and versioned blind indexes (never prints secrets)."
    )
    parser.add_argument("--db", default=os.environ.get("RESQNET_DB", "resqnet.db"), help="SQLite database path.")
    parser.add_argument(
        "--keys-env",
        default="RESQNET_DATA_KEYS",
        help="Environment variable containing JSON keyring map {key_id: key} (default: RESQNET_DATA_KEYS).",
    )
    parser.add_argument("--active-key-id", required=True, help="Target active key_id to re-encrypt records to.")
    parser.add_argument("--actor", default="admin-cli", help="Audit actor recorded for rotation.")
    args = parser.parse_args(argv)

    if not os.path.isfile(args.db):
        print(f"ERROR: Database file not found: {args.db}", file=sys.stderr)
        return 1

    raw = os.environ.get(args.keys_env, "").strip()
    if not raw:
        print(f"ERROR: Environment variable {args.keys_env!r} is missing or empty.", file=sys.stderr)
        return 1
    try:
        keyring = json.loads(raw)
    except Exception:
        print(f"ERROR: {args.keys_env!r} must be valid JSON mapping key_id -> key.", file=sys.stderr)
        return 1

    try:
        store = Store(args.db, data_keys=keyring, active_key_id=args.active_key_id)
    except RuleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    try:
        migrated = store.rotate_callback_keys(actor=args.actor)
    except RuleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()

    print(f"OK: Rotated {migrated} callback record(s) to active_key_id={args.active_key_id}.")
    print("Verify zero remaining old key_id rows before retiring old keys from RESQNET_DATA_KEYS.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
