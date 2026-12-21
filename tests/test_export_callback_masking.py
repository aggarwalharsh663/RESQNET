"""Regression tests for privacy-safe callback_masked exports with encrypted and legacy rows."""
import json
import tempfile
import unittest
from pathlib import Path

from resqnet.core import Store, mask_phone


class ExportCallbackMaskingTests(unittest.TestCase):
    def test_mask_phone_refuses_to_expose_ciphertext(self):
        ct = "enc1:aabbccdd:11223344:deadbeef"
        self.assertEqual(mask_phone(ct), "[REDACTED]")
        self.assertEqual(mask_phone(""), "")
        self.assertEqual(mask_phone(None), "")
        self.assertEqual(mask_phone("+919876543210"), "*********3210")

    def test_encrypted_and_legacy_callback_exports_emit_fixed_placeholder(self):
        with tempfile.TemporaryDirectory() as td:
            db = str(Path(td) / "exp_cb.db")
            key = "synthetic-export-key-2026"
            s = Store(db, data_key=key)
            try:
                cid_enc, _ = s.submit_report(12.9165, 80.1006, 10, "+919876543210", "road_crash")
                raw_ct, raw_hmac = s.db.execute(
                    "SELECT callback, callback_hmac FROM cases WHERE id=?", (cid_enc,)
                ).fetchone()
                self.assertTrue(raw_ct.startswith("v2:aes256gcm:"))

                # Also insert a legacy plaintext row, an empty row, and a tampered ciphertext row
                with s.lock:
                    with s._tx():
                        s.db.execute(
                            "INSERT INTO cases(id,created,state,owner,owner_account_id,version,lat,lon,accuracy_m,"
                            "landmark,callback,callback_hmac,incident_type,context,media_consent,witness_token,last_update)"
                            " VALUES('RQ-9001',1000,'RECEIVED','unassigned','',1,12.9,80.1,5,'L1','+919800001234','','road_crash','',0,'sha256:x',1000),"
                            "('RQ-9002',999,'RECEIVED','unassigned','',1,12.9,80.1,5,'L2','','','road_crash','',0,'sha256:y',999),"
                            "('RQ-9003',998,'RECEIVED','unassigned','',1,12.9,80.1,5,'L3','v2:aes256gcm:k1:bad:tampered','','road_crash','',0,'sha256:z',998)"
                        )

                raw_export = s.export(limit=10)
                self.assertNotIn("enc1:", raw_export)
                self.assertNotIn(raw_ct, raw_export)
                self.assertNotIn(raw_hmac, raw_export)
                self.assertNotIn("callback_hmac", raw_export)
                self.assertNotIn("9876543210", raw_export)
                self.assertNotIn("9800001234", raw_export)
                self.assertNotIn("deadbeef", raw_export)
                self.assertNotIn("tampered", raw_export)

                parsed = json.loads(raw_export)
                by_id = {c["id"]: c for c in parsed["cases"]}
                self.assertEqual(by_id[cid_enc]["callback_masked"], "[REDACTED]")
                self.assertEqual(by_id["RQ-9001"]["callback_masked"], "[REDACTED]")
                self.assertEqual(by_id["RQ-9002"]["callback_masked"], "")
                # Tampered ciphertext does NOT crash export or leak corrupted bytes
                self.assertEqual(by_id["RQ-9003"]["callback_masked"], "[REDACTED]")
            finally:
                s.close()

            # Reopen WITHOUT data_key: export must still succeed safely without decryption
            s_nokey = Store(db, data_key=None)
            try:
                raw_export_nk = s_nokey.export(limit=10)
                self.assertNotIn("enc1:", raw_export_nk)
                self.assertNotIn("9876543210", raw_export_nk)
                parsed_nk = json.loads(raw_export_nk)
                for c in parsed_nk["cases"]:
                    if c["id"] != "RQ-9002":
                        self.assertEqual(c["callback_masked"], "[REDACTED]")
            finally:
                s_nokey.close()

            # Reopen WITH wrong data_key: startup key validation fails closed before serving traffic
            from resqnet.core import RuleError
            with self.assertRaises(RuleError):
                Store(db, data_key="wrong-key-2026")


if __name__ == "__main__":
    unittest.main()
