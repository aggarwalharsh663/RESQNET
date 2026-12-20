"""Regression tests proving exports contain a consistent snapshot of newest cases and ONLY their events."""
import json
import tempfile
import unittest
from pathlib import Path

from resqnet.core import Store


class _Clock:
    def __init__(self, start=1000.0):
        self.t = start

    def __call__(self):
        self.t += 1.0
        return self.t


class ExportConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.clk = _Clock(1000.0)
        self.store = Store(str(Path(self.tmp.name) / "export_cons.db"), clock=self.clk)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def test_limited_export_never_mixes_newest_cases_with_older_events(self):
        # Create 10 older cases with multiple events each
        old_ids = []
        for i in range(10):
            cid, _ = self.store.submit_report(12.9, 80.1, 10, f"+91980001{i:04d}", "road_crash")
            self.store.act(cid, "operator", "Operator 01", "start_review")
            self.store.act(cid, "operator", "Operator 01", "note", reason=f"old note {i}")
            old_ids.append(cid)

        # Create 3 newest cases with distinct events
        new_ids = []
        for i in range(3):
            cid, _ = self.store.submit_report(12.91, 80.11, 10, f"+91980002{i:04d}", "road_crash")
            self.store.act(cid, "operator", "Operator 02", "start_review")
            self.store.act(cid, "operator", "Operator 02", "note", reason=f"new note {i}")
            new_ids.append(cid)

        # Export limit=3 -> must contain ONLY the 3 newest cases and ONLY their 9 events
        out = json.loads(self.store.export(limit=3))
        exported_case_ids = {c["id"] for c in out["cases"]}
        self.assertEqual(exported_case_ids, set(new_ids))
        self.assertTrue(exported_case_ids.isdisjoint(set(old_ids)))

        self.assertTrue(len(out["events"]) >= 9)
        for ev in out["events"]:
            self.assertIn(ev["case_id"], exported_case_ids)
            self.assertNotIn(ev["case_id"], old_ids)

        # Deterministic ascending seq order and accurate metadata
        seqs = [e["seq"] for e in out["events"]]
        self.assertEqual(seqs, sorted(seqs))
        self.assertEqual(len(seqs), len(set(seqs)))
        meta = out["metadata"]
        self.assertEqual(meta["snapshot_scope"], "latest_cases_with_events")
        self.assertEqual(meta["case_count"], len(out["cases"]))
        self.assertEqual(meta["event_count"], len(out["events"]))
        self.assertEqual(meta["limit"], 3)
        self.assertFalse(meta["events_truncated"])

    def test_empty_export_returns_empty_lists_and_accurate_metadata(self):
        out = json.loads(self.store.export(limit=10))
        self.assertEqual(out["cases"], [])
        self.assertEqual(out["events"], [])
        self.assertEqual(out["metadata"]["case_count"], 0)
        self.assertEqual(out["metadata"]["event_count"], 0)
        self.assertFalse(out["metadata"]["events_truncated"])


if __name__ == "__main__":
    unittest.main()
