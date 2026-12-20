"""Tests for hashed witness tokens, expiry/revocation, existence oracle, and hardened redaction."""
import json
import sqlite3
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path
from urllib import error as urlerr
from urllib import request as urlreq

import server
from resqnet.core import (
    ForbiddenError,
    Store,
    WITNESS_TOKEN_TTL_S,
    hash_witness_token,
    redact_sensitive,
)


class _Clock:
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        return self.t


class WitnessTokenAndPrivacyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self.tmp.name) / "wt_priv.db")
        self.clk = _Clock(1000.0)
        self.store = Store(self.db_path, clock=self.clk)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_witness_token_stored_hashed_never_plaintext(self):
        cid, raw_tok = self.store.submit_report(12.9165, 80.1006, 10, "+919800000081", "road_crash")
        row = self.store.db.execute("SELECT witness_token FROM cases WHERE id=?", (cid,)).fetchone()
        self.assertTrue(row["witness_token"].startswith("sha256:"))
        self.assertNotEqual(row["witness_token"], raw_tok)
        self.assertNotIn(raw_tok, row["witness_token"])
        self.assertEqual(row["witness_token"], hash_witness_token(raw_tok, cid))

        # Legitimate witness can view status with raw bearer token
        self.assertEqual(self.store.witness_view(cid, raw_tok)["state"], "RECEIVED")

    def test_wrong_case_expired_and_revoked_tokens_return_identical_error(self):
        cid1, tok1 = self.store.submit_report(12.9165, 80.1006, 10, "+919800000082", "road_crash")
        cid2, _ = self.store.submit_report(12.9165, 80.1006, 10, "+919800000083", "road_crash")

        # Cross-case token reuse
        with self.assertRaises(ForbiddenError) as ctx_cross:
            self.store.witness_view(cid2, tok1)
        # Nonexistent case ID (must NOT raise 404 / reveal existence)
        with self.assertRaises(ForbiddenError) as ctx_missing:
            self.store.witness_view("RQ-999999", tok1)
        self.assertEqual(str(ctx_cross.exception), str(ctx_missing.exception))

        # Revocation
        self.assertTrue(self.store.revoke_witness_token(cid1))
        with self.assertRaises(ForbiddenError) as ctx_rev:
            self.store.witness_view(cid1, tok1)
        self.assertEqual(str(ctx_rev.exception), str(ctx_missing.exception))

        # Expiry
        cid3, tok3 = self.store.submit_report(12.9165, 80.1006, 10, "+919800000084", "road_crash")
        self.clk.t += WITNESS_TOKEN_TTL_S + 1
        with self.assertRaises(ForbiddenError) as ctx_exp:
            self.store.witness_view(cid3, tok3)
        self.assertEqual(str(ctx_exp.exception), str(ctx_missing.exception))

    def test_legacy_plaintext_token_migrates_to_hash_in_place(self):
        legacy_path = str(Path(self.tmp.name) / "legacy_wt.db")
        con = sqlite3.connect(legacy_path)
        con.executescript(
            """
            CREATE TABLE cases (
              id TEXT PRIMARY KEY, created REAL, state TEXT, owner TEXT,
              lat REAL, lon REAL, accuracy_m REAL, landmark TEXT, callback TEXT,
              incident_type TEXT, context TEXT, media_consent INTEGER, witness_token TEXT,
              callback_verified INTEGER DEFAULT 0, location_confirmed INTEGER DEFAULT 0,
              duplicates_checked INTEGER DEFAULT 0, responder TEXT, facility TEXT,
              task_sent REAL, summary_sent REAL, last_update REAL, merged_into TEXT,
              escalated INTEGER DEFAULT 0
            );
            INSERT INTO cases(id,created,state,owner,lat,lon,accuracy_m,landmark,callback,incident_type,context,media_consent,witness_token,last_update)
              VALUES('RQ-1042', 1000.0, 'RECEIVED', 'legacy_unknown', 12.9, 80.1, 10, 'L1', '+919800000085', 'road_crash', '', 0, 'legacy-plain-secret', 1000.0);
            """
        )
        con.commit()
        con.close()

        s = Store(legacy_path)
        try:
            stored = s.db.execute("SELECT witness_token FROM cases WHERE id='RQ-1042'").fetchone()[0]
            self.assertTrue(stored.startswith("sha256:"))
            self.assertNotIn("legacy-plain-secret", stored)
            self.assertEqual(s.witness_view("RQ-1042", "legacy-plain-secret")["state"], "RECEIVED")
        finally:
            s.close()

    def test_http_witness_endpoint_has_no_case_existence_oracle(self):
        cid, _ = self.store.submit_report(12.9165, 80.1006, 10, "+919800000086", "road_crash")
        orig_store = server.store
        server.store = self.store
        server.limiter.reset()
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            def _probe(case_id):
                req = urlreq.Request(f"{base}/api/reports/{case_id}", headers={"X-Witness-Token": "bad-token"})
                try:
                    with urlreq.urlopen(req, timeout=5) as r:
                        return r.status, json.loads(r.read().decode("utf-8"))
                except urlerr.HTTPError as e:
                    with e:
                        return e.code, json.loads(e.read().decode("utf-8"))

            st_real, body_real = _probe(cid)
            st_fake, body_fake = _probe("RQ-999999")
            self.assertEqual(st_real, 403)
            self.assertEqual(st_real, st_fake)
            self.assertEqual(body_real, body_fake)
        finally:
            httpd.shutdown()
            httpd.server_close()
            server.store = orig_store

    def test_redaction_covers_intl_phones_labels_emails_ids_and_addresses(self):
        samples = [
            "Call me at +44 20 7946 0958 please",
            "callback: +91 98765-43210",
            "Reach me via whatsapp (415) 555-0199",
            "Email victim@example.org or PAN ABCDE1234F",
            "Aadhaar 1234 5678 9012 near Flat No. 4B, Sector 12",
        ]
        for s in samples:
            r = redact_sensitive(s)
            self.assertNotIn("7946", r)
            self.assertNotIn("98765", r)
            self.assertNotIn("555-0199", r)
            self.assertNotIn("victim@example.org", r)
            self.assertNotIn("ABCDE1234F", r)
            self.assertNotIn("1234 5678 9012", r)
            self.assertNotIn("Flat No. 4B", r)
            self.assertNotIn("Sector 12", r)

    def test_export_excludes_token_metadata_and_raw_callback(self):
        self.store.submit_report(
            12.9165, 80.1006, 10, "+919800000087", "road_crash",
            landmark="Near House 12B", context="call me at +91 9876543210",
        )
        raw = json.dumps(self.store.export())
        self.assertNotIn("witness_token", raw)
        self.assertNotIn("witness_token_expires_at", raw)
        self.assertNotIn("witness_token_revoked", raw)
        self.assertNotIn("+919800000087", raw)
        self.assertNotIn("9876543210", raw)
        self.assertNotIn("House 12B", raw)


if __name__ == "__main__":
    unittest.main()
