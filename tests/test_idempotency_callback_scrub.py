"""Regression tests ensuring persisted idempotency responses never store plaintext callbacks or secrets."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from resqnet.core import ConflictError, Store, request_fingerprint


class IdempotencyCallbackScrubTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "idem_scrub.db")
        self.data_key = "synthetic-master-key-2026"
        self.store = Store(self.db_path, data_key=self.data_key)
        self.store.provision_account("op-01", "operator", "Operator 01", "Op01PassStrong!2026")
        self.store.provision_account("op-02", "operator", "Operator 02", "Op02PassStrong!2026")

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_idempotent_operator_action_never_persists_plaintext_callback_or_tokens(self):
        phone = "+919876543210"
        cid, raw_wt = self.store.submit_report(
            12.9165, 80.1006, 10, phone, "road_crash",
            landmark="Flat 4B near gate",
            context="Patient: Aarav Patel, diabetic, TN 09 AB 1234",
        )

        # Confirm callback is encrypted at rest in cases table
        raw_case = self.store.db.execute("SELECT callback FROM cases WHERE id=?", (cid,)).fetchone()[0]
        self.assertTrue(raw_case.startswith("v2:aes256gcm:"))
        self.assertNotIn("9876543210", raw_case)

        # Perform idempotent operator action
        fp = request_fingerprint({"op": f"action:{cid}", "case_id": cid, "body": {"action": "start_review"}})
        idem = (f"action:{cid}", "op-01", "idem-op-1", fp, 300)
        mode, (code, live_resp) = self.store.act_idempotent(
            cid, "operator", "Operator 01", "start_review",
            idempotency=idem, owner_account_id="op-01",
        )
        self.assertEqual(mode, "executed")
        self.assertEqual(code, 200)
        # Authorized live response still returns decrypted callback for operator workflow
        self.assertEqual(live_resp["callback"], phone)

        # Inspect persisted SQLite idempotency_keys.response_json directly
        raw_idem = self.store.db.execute(
            "SELECT response_json FROM idempotency_keys WHERE idem_key='idem-op-1'"
        ).fetchone()[0]
        self.assertNotIn(phone, raw_idem)
        self.assertNotIn("9876543210", raw_idem)
        self.assertNotIn(raw_wt, raw_idem)
        self.assertNotIn('"callback"', raw_idem)
        self.assertNotIn('"callback_hmac"', raw_idem)
        self.assertNotIn('"witness_token"', raw_idem)
        self.assertNotIn('"witness_token_expires_at"', raw_idem)
        self.assertNotIn('"witness_token_revoked"', raw_idem)
        self.assertNotIn("Aarav Patel", raw_idem)
        self.assertNotIn("diabetic", raw_idem)
        self.assertNotIn("TN 09 AB 1234", raw_idem)
        self.assertNotIn("Flat 4B", raw_idem)

        # Replay returns sanitized result without leaking callback
        mode_rep, (rep_code, rep_resp) = self.store.act_idempotent(
            cid, "operator", "Operator 01", "start_review",
            idempotency=idem, owner_account_id="op-01",
        )
        self.assertEqual(mode_rep, "replay")
        self.assertEqual(rep_code, 200)
        self.assertEqual(rep_resp["id"], cid)
        self.assertEqual(rep_resp["state"], "UNDER_REVIEW")
        self.assertNotIn("callback", rep_resp)
        self.assertNotIn("witness_token", rep_resp)

        # Normal authorized operator read still decrypts callback cleanly
        self.assertEqual(self.store.get(cid)["callback"], phone)

    def test_isolation_different_caller_payload_and_operation(self):
        phone = "+919800001122"
        cid, _ = self.store.submit_report(12.9165, 80.1006, 10, phone, "road_crash")
        fp1 = request_fingerprint({"op": f"action:{cid}", "body": {"action": "start_review"}})
        fp2 = request_fingerprint({"op": f"action:{cid}", "body": {"action": "verify_callback"}})
        idem1 = (f"action:{cid}", "op-01", "shared-k", fp1, 300)

        self.store.act_idempotent(cid, "operator", "Operator 01", "start_review", idempotency=idem1, owner_account_id="op-01")

        # Same key + same caller + different payload -> ConflictError
        with self.assertRaises(ConflictError):
            self.store.act_idempotent(
                cid, "operator", "Operator 01", "verify_callback",
                idempotency=(f"action:{cid}", "op-01", "shared-k", fp2, 300),
                owner_account_id="op-01",
            )

        # Same key + different caller -> isolated (no replay disclosure)
        mode_other, _ = self.store.act_idempotent(
            cid, "operator", "Operator 02", "verify_callback",
            idempotency=(f"action:{cid}", "op-02", "shared-k", fp2, 300),
            owner_account_id="op-02",
        )
        self.assertEqual(mode_other, "executed")

    def test_legacy_plaintext_idempotency_rows_scrubbed_on_migration_and_restart(self):
        dirty = json.dumps({
            "id": "RQ-1042",
            "state": "UNDER_REVIEW",
            "callback": "+919999888877",
            "callback_hmac": "abc123",
            "witness_token": "sha256:deadbeef",
            "token": "raw-secret-token",
            "context": "Patient: Neha Verma, diabetic",
        })
        with self.store.lock:
            with self.store._tx():
                self.store.db.execute(
                    "INSERT INTO idempotency_keys(scope,owner_id,idem_key,fingerprint,status,response_code,response_json,created_at,expires_at)"
                    " VALUES('action:RQ-1042','op-01','legacy-k','fp-leg','completed',200,?,?,?)",
                    (dirty, 1000.0, 9999999999.0),
                )
        self.store.close()

        # Reopen triggers Store._migrate() scrubbing legacy rows in place
        self.store = Store(self.db_path, data_key=self.data_key)
        cleaned_raw = self.store.db.execute(
            "SELECT response_json FROM idempotency_keys WHERE idem_key='legacy-k'"
        ).fetchone()[0]
        self.assertNotIn("+919999888877", cleaned_raw)
        self.assertNotIn('"callback"', cleaned_raw)
        self.assertNotIn("raw-secret-token", cleaned_raw)
        self.assertNotIn("witness_token", cleaned_raw)
        self.assertNotIn("Neha Verma", cleaned_raw)
        self.assertNotIn("diabetic", cleaned_raw)
        parsed = json.loads(cleaned_raw)
        self.assertEqual(parsed["id"], "RQ-1042")
        self.assertEqual(parsed["state"], "UNDER_REVIEW")

    def test_failed_action_rolls_back_idempotency_record(self):
        cid, _ = self.store.submit_report(12.9165, 80.1006, 10, "+919800002233", "road_crash")
        fp = request_fingerprint({"op": f"action:{cid}", "body": {"action": "start_review"}})
        idem = (f"action:{cid}", "op-01", "fail-k", fp, 300)
        with mock.patch.object(self.store, "_store_completed_idempotency_in_tx", side_effect=RuntimeError("boom")):
            with self.assertRaises(RuntimeError):
                self.store.act_idempotent(
                    cid, "operator", "Operator 01", "start_review",
                    idempotency=idem, owner_account_id="op-01",
                )
        self.assertEqual(self.store.get(cid)["state"], "RECEIVED")
        cnt = self.store.db.execute("SELECT COUNT(*) FROM idempotency_keys WHERE idem_key='fail-k'").fetchone()[0]
        self.assertEqual(cnt, 0)


if __name__ == "__main__":
    unittest.main()
