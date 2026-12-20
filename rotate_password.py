"""Administrative CLI to explicitly rotate an account's password in a persistent RESQNET database.

Examples:
  # Interactive prompt (recommended: keeps password out of shell history and process arguments)
  py rotate_password.py --db resqnet.db --account op-01

  # Non-interactive via environment variable (suitable for CI / secret managers)
  $env:NEW_PW = "StrongPassphrase!2026"
  py rotate_password.py --db resqnet.db --account op-01 --password-env NEW_PW

  # Force the user to change the rotated password on next login
  py rotate_password.py --db resqnet.db --account resp-sim-07 --must-change-password
"""
import argparse
import getpass
import os
import sys

from resqnet.core import ForbiddenError, NotFoundError, RuleError, Store


def _read_new_password(password_env):
    if password_env:
        pw = os.environ.get(password_env)
        if pw is None or pw == "":
            raise SystemExit(f"ERROR: Environment variable {password_env!r} is missing or empty.")
        return pw
    first = getpass.getpass("New password: ")
    second = getpass.getpass("Confirm new password: ")
    if first != second:
        raise SystemExit("ERROR: Passwords do not match.")
    return first


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Explicitly rotate an existing RESQNET account password (never prints secrets)."
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("RESQNET_DB", "resqnet.db"),
        help="Path to the SQLite database (default: $RESQNET_DB or resqnet.db).",
    )
    parser.add_argument(
        "--account",
        required=True,
        help="Account ID to rotate (e.g. op-01, resp-sim-07, fac-city).",
    )
    parser.add_argument(
        "--password-env",
        default="",
        help="Optional environment variable name holding the new password (avoids argv exposure).",
    )
    parser.add_argument(
        "--actor",
        default="admin-cli",
        help="Audit actor recorded for the rotation event (default: admin-cli).",
    )
    parser.add_argument(
        "--must-change-password",
        action="store_true",
        help="Flag the account so the user must rotate the password again on next sign-in.",
    )
    args = parser.parse_args(argv)

    if not os.path.isfile(args.db):
        print(f"ERROR: Database file not found: {args.db}", file=sys.stderr)
        return 1

    new_password = _read_new_password(args.password_env.strip())
    store = Store(args.db)
    try:
        new_version = store.rotate_account_password(
            args.account.strip(),
            new_password,
            actor=args.actor.strip() or "admin-cli",
            source="admin_rotated",
            must_change_password=args.must_change_password,
        )
    except (NotFoundError, ForbiddenError, RuleError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    finally:
        store.close()

    flag = " (must_change_password=true)" if args.must_change_password else ""
    print(f"OK: Rotated password for {args.account.strip()} (password_version={new_version}){flag}.")
    print("Existing sessions for this account are invalidated immediately on their next request.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
