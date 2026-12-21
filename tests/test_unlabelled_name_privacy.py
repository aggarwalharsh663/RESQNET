"""Regression tests for contextual unlabelled-name redaction and false-positive preservation."""
import json
import tempfile
import unittest
from pathlib import Path

from resqnet.core import Store, redact_sensitive


class UnlabelledNamePrivacyTests(unittest.TestCase):
    def test_unlabelled_names_before_predicates_are_redacted(self):
        cases = [
            ("Ravi Kumar is diabetic", "Ravi Kumar"),
            ("Ananya Iyer was unconscious near gate", "Ananya Iyer"),
            ("Suresh Nair fell off bike", "Suresh Nair"),
            ("Vikram Singh Deo reported bleeding", "Vikram Singh Deo"),
        ]
        for raw, name in cases:
            out = redact_sensitive(raw)
            self.assertNotIn(name, out, msg=f"Leaked {name!r} in {out!r}")
            self.assertIn("[redacted-name]", out)

        # Ensure clinical word is also redacted alongside name
        out_diab = redact_sensitive("Ravi Kumar is diabetic")
        self.assertNotIn("diabetic", out_diab)
        self.assertIn("[redacted-clinical]", out_diab)

    def test_ordinary_status_and_place_phrases_stay_readable(self):
        preserved = [
            "vehicle on fire",
            "City Hospital is notified",
            "Outer Ring Road is blocked",
            "Heavy Traffic is reported",
            "Main Road is flooded",
            "patient stable and alert",
        ]
        for text in preserved:
            out = redact_sensitive(text)
            self.assertNotIn("[redacted-name]", out, msg=f"False positive on {text!r}: {out!r}")

    def test_facility_view_and_export_redact_unlabelled_names_while_operator_keeps_record(self):
        with tempfile.TemporaryDirectory() as td:
            s = Store(str(Path(td) / "unlab.db"), data_key="synthetic-key-2026")
            try:
                cid, _ = s.submit_report(
                    12.9165, 80.1006, 10, "+919800001234", "road_crash",
                    landmark="Near bus stop",
                    context="Ravi Kumar is diabetic and needs help near gate",
                )
                s.act(cid, "operator", "Operator 01", "start_review")
                s.act(cid, "operator", "Operator 01", "verify_callback")
                s.act(cid, "operator", "Operator 01", "confirm_location")
                s.act(cid, "operator", "Operator 01", "check_duplicates")
                s.act(cid, "operator", "Operator 01", "approve")
                s.act(cid, "operator", "Operator 01", "send_task", responder="SIM-07")
                s.act(cid, "responder", "SIM-07", "accept")
                s.act(cid, "responder", "SIM-07", "en_route")
                s.act(cid, "operator", "Operator 01", "send_summary", facility="ED")

                # Operator retains original record for emergency handling
                self.assertIn("Ravi Kumar", s.get(cid)["context"])
                # Facility view and export both redact unlabelled name and clinical term
                fv = s.facility_view("ED")[0]
                self.assertNotIn("Ravi Kumar", fv["context"])
                self.assertNotIn("diabetic", fv["context"])
                self.assertNotIn("callback", fv)

                exp = json.loads(s.export(limit=5))["cases"][0]
                self.assertNotIn("Ravi Kumar", exp["context"])
                self.assertNotIn("diabetic", exp["context"])
                self.assertEqual(exp["callback_masked"], "[REDACTED]")
            finally:
                s.close()


if __name__ == "__main__":
    unittest.main()
