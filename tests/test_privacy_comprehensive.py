"""Adversarial synthetic tests for names, clinical text, vehicle plates, nested objects, and false positives."""
import json
import tempfile
import unittest
from pathlib import Path

from resqnet.core import Store, redact_nested, redact_sensitive


class ComprehensivePrivacyRedactionTests(unittest.TestCase):
    def test_patient_names_redacted(self):
        cases = [
            ("Patient name: Rajesh Kumar Sharma", "Rajesh Kumar Sharma"),
            ("victim is ANANYA IYER near gate", "ANANYA IYER"),
            ("Caller: Mr. Suresh Nair reported crash", "Suresh Nair"),
            ("Dr. Priya Menon advised rest", "Priya Menon"),
            ("driver name: Vikram Singh", "Vikram Singh"),
        ]
        for raw, secret in cases:
            out = redact_sensitive(raw)
            self.assertNotIn(secret, out, msg=f"Leaked {secret!r} in {out!r}")
            self.assertIn("[redacted-name]", out)

    def test_clinical_details_redacted(self):
        cases = [
            ("diagnosed with acute concussion and fracture", "concussion"),
            ("history of hypertension, on insulin", "hypertension"),
            ("BP: 140/90 and SpO2: 92%", "140/90"),
            ("allergic to penicillin, pregnant 6 months", "penicillin"),
            ("severe internal bleeding and unconscious", "unconscious"),
        ]
        for raw, secret in cases:
            out = redact_sensitive(raw)
            self.assertNotIn(secret, out, msg=f"Leaked {secret!r} in {out!r}")
            self.assertIn("[redacted-clinical]", out)

    def test_vehicle_plates_and_dob_redacted(self):
        cases = [
            ("hit by TN 09 AB 1234", "TN 09 AB 1234"),
            ("car MH-12-DE-1433 fled", "MH-12-DE-1433"),
            ("bike DL1CAA1234 skidded", "DL1CAA1234"),
            ("plate: KA01MX9999", "KA01MX9999"),
        ]
        for raw, secret in cases:
            out = redact_sensitive(raw)
            self.assertNotIn(secret, out, msg=f"Leaked {secret!r} in {out!r}")
            self.assertIn("[redacted-vehicle]", out)

        dob_out = redact_sensitive("DOB: 1994-07-15")
        self.assertNotIn("1994-07-15", dob_out)
        self.assertIn("[redacted-dob]", dob_out)

    def test_sum_id_not_over_redacted_as_phone(self):
        raw = "SUM-12345678abcd · City Hospital ED (simulated)"
        out = redact_sensitive(raw)
        self.assertIn("SUM-12345678abcd", out)
        self.assertNotIn("[redacted-phone]", out)

    def test_nested_redaction_and_null_safety_preserve_original(self):
        self.assertEqual(redact_sensitive(None), "")
        src = {
            "meta": {"note": "Patient: Aarav Patel, diabetic, TN09AB1234"},
            "items": ["call me at +91 9876543210", None, 42],
        }
        red = redact_nested(src)
        # Original object untouched
        self.assertIn("Aarav Patel", src["meta"]["note"])
        # Redacted copy sanitized
        self.assertNotIn("Aarav Patel", red["meta"]["note"])
        self.assertNotIn("diabetic", red["meta"]["note"])
        self.assertNotIn("TN09AB1234", red["meta"]["note"])
        self.assertNotIn("9876543210", red["items"][0])
        self.assertIsNone(red["items"][1])
        self.assertEqual(red["items"][2], 42)

    def test_source_record_preserved_while_export_and_facility_view_redacted(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(str(Path(td) / "priv.db"))
            try:
                cid, _ = s.submit_report(
                    12.9165, 80.1006, 10, "+919800000091", "road_crash",
                    landmark="Flat 4B near bus stop",
                    context="Patient: Kavya Rao, unconscious, TN 09 AB 1234",
                )
                # Original record preserved for authorized operator
                orig = s.get(cid)
                self.assertIn("Kavya Rao", orig["context"])
                # Export is redacted
                exp = json.loads(s.export())["cases"][0]
                self.assertNotIn("Kavya Rao", exp["context"])
                self.assertNotIn("unconscious", exp["context"])
                self.assertNotIn("TN 09 AB 1234", exp["context"])
                self.assertNotIn("Flat 4B", exp["landmark"])
            finally:
                s.close()


if __name__ == "__main__":
    unittest.main()
