"""Regression corpus for redaction precision (true positives vs false positives)."""
import unittest

from resqnet.core import redact_sensitive


class RedactionPrecisionCorpusTests(unittest.TestCase):
    def test_operational_roads_landmarks_and_status_preserved(self):
        preserved = [
            "Outer Ring Road crash",
            "Near Outer Ring Road",
            "Road accident reported",
            "City Hospital ready",
            "vehicle on fire",
            "The ambulance is on Ring Road",
            "Hospital Road traffic blocked",
            "John is waiting near City Hospital",
        ]
        for text in preserved:
            out = redact_sensitive(text)
            self.assertNotIn("[redacted-address]", out, msg=f"False-positive address redaction on {text!r}: {out!r}")
            self.assertNotIn("[redacted-vehicle]", out, msg=f"False-positive vehicle redaction on {text!r}: {out!r}")

        # Verify specific operational keywords remain intact
        self.assertEqual(redact_sensitive("Outer Ring Road crash"), "Outer Ring Road crash")
        self.assertEqual(redact_sensitive("Road accident reported"), "Road accident reported")
        self.assertEqual(redact_sensitive("Hospital Road traffic blocked"), "Hospital Road traffic blocked")
        self.assertEqual(redact_sensitive("City Hospital ready"), "City Hospital ready")
        self.assertEqual(redact_sensitive("vehicle on fire"), "vehicle on fire")

    def test_true_positive_names_clinical_and_numbered_addresses_still_redacted(self):
        # Names + clinical
        out1 = redact_sensitive("Ravi Kumar is diabetic")
        self.assertNotIn("Ravi Kumar", out1)
        self.assertNotIn("diabetic", out1)

        out2 = redact_sensitive("Patient Ravi Kumar")
        self.assertNotIn("Ravi Kumar", out2)

        out3 = redact_sensitive("Patient is unconscious")
        self.assertNotIn("unconscious", out3)
        self.assertIn("[redacted-clinical]", out3)

        # Private numbered addresses still redacted
        for raw, secret in [
            ("Flat No. 4B near gate", "4B"),
            ("House 12B", "12B"),
            ("Sector 12", "Sector 12"),
            ("Road No. 5", "Road No. 5"),
            ("Street 14A", "Street 14A"),
            ("Lane #7", "Lane #7"),
        ]:
            out = redact_sensitive(raw)
            self.assertNotIn(secret, out, msg=f"Missed private address {secret!r} in {out!r}")
            self.assertIn("[redacted-address]", out)


if __name__ == "__main__":
    unittest.main()
