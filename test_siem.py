"""Unit tests for Home SIEM Detection Engine."""
import tempfile
import unittest
from pathlib import Path

from siem_engine import DetectionEngine, SIEMDatabase


class TestHomeSIEM(unittest.TestCase):
    def test_attack_simulation_triggers_all_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db = SIEMDatabase(Path(tmp) / "test_siem.db")
            engine = DetectionEngine(db)
            sample = Path(__file__).resolve().parent / "samples" / "attack_simulation.log"
            res = engine.ingest_file(sample)
            self.assertEqual(res["events_processed"], 15)
            self.assertGreaterEqual(res["alerts_triggered"], 4)

            summary = db.get_summary()
            rule_ids = {a["rule_id"] for a in summary["alerts"]}
            self.assertIn("SIEM-001", rule_ids)  # SSH Brute-Force
            self.assertIn("SIEM-002", rule_ids)  # Login after Brute-Force
            self.assertIn("SIEM-003", rule_ids)  # Suspicious Sudo Payload Fetch
            self.assertIn("SIEM-004", rule_ids)  # Web SQLi / Traversal


if __name__ == "__main__":
    unittest.main()
