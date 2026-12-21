"""Maintenance CLI to verify encrypted callback migration, truncate WAL, and VACUUM SQLite storage.

Run while the server is stopped (or during a maintenance window):
  $env:RESQNET_DATA_KEYS = '{"k1":"base64:..."}'
  py sanitize_db.py --db resqnet.db

NOTE: VACUUM + wal_checkpoint(TRUNCATE) + secure_delete reduce residual plaintext inside SQLite
files and WAL logs, but do NOT guarantee forensic erasure on SSDs, snapshots, or external backups.
"""
import argparse
import json
import os
import sys

from resqnet.core import RuleError, Store


def main(argv=None):
    parser = argparse.ArgumentParser(description="Verify migration, prune expired state, checkpoint WAL, and VACUUM.")
    parser.add_argument("--db", default=os.environ.get("RESQNET_DB", "resqnet.db"), help="SQLite database path.")
    parser.add_argument("--keys-env", default="RESQNET_DATA_KEYS", help="Optional JSON keyring env var.")
    parser.add_argument("--key-env", default="RESQNET_DATA_KEY", help="Optional single data-key env var.")
    parser.add_argument("--active-key-id", default=os.environ.get("RESQNET_ACTIVE_KEY_ID") or None)
    args = parser.parse_args(argv)

    if not os.path.isfile(args.db):
        print(f"ERROR: Database file not found: {args.db}", file=sys.stderr)
        return 1

    data_keys = None
    data_key = None
    raw_keys = os.environ.get(args.keys_env, "").strip()
    if raw_keys:
        try:
            data_keys = json.loads(raw_keys)
        except Exception:
            print(f"ERROR: {args.keys_env!r} must be valid JSON.", file=sys.stderr)
            return 1
    else:
        data_key = os.environ.get(args.key_env, "").strip() or None

    try:
        store = Store(args.db, data_key=data_key, data_keys=data_keys, active_key_id=args.active_key_id)
    except RuleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1

    try:
        result = store.sanitize_storage()
    except RuleError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()

    print(
        f"OK: unmigrated_callbacks={result['unmigrated_callbacks']} "
        f"wal_checkpoint={result['wal_checkpoint']} vacuum={result['vacuum']}"
    )
    print("Reminder: Rotate or purge old unencrypted backups and WAL snapshots separately.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
