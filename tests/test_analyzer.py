import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from analyzer import analyze_pcap
from analyzer import events_for_finding
from case_store import get_case, list_cases, save_case
from report import make_report

class AnalyzerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        demo = ROOT / "data" / "demo.pcap"
        if not demo.exists():
            import subprocess
            subprocess.run([sys.executable, str(ROOT / "scripts" / "create_demo_pcap.py")], check=True)
        cls.result = analyze_pcap(demo.read_bytes())

    def test_demo_capture_has_expected_content(self):
        self.assertGreater(self.result["packet_count"], 0)
        self.assertIn("DNS", self.result["protocols"]["protocol"].tolist())
        self.assertGreater(len(self.result["conversations"]), 0)
        self.assertFalse(self.result["dns"].empty)
        self.assertGreaterEqual(len(self.result["findings"]), 1)

    def test_finding_links_back_to_packet_evidence(self):
        finding = self.result["findings"][0]
        evidence = events_for_finding(self.result, finding)
        self.assertGreater(len(evidence), 0)

    def test_report_includes_notes_and_caveat(self):
        report = make_report(self.result, "demo.pcap", "Observed synthetic DNS requests.")
        self.assertIn("Observed synthetic DNS requests.", report)
        self.assertIn("does not establish that activity is malicious", report)

    def test_local_case_can_be_created_updated_and_listed(self):
        import tempfile
        with tempfile.TemporaryDirectory() as directory:
            database = Path(directory) / "cases.sqlite3"
            finding = self.result["findings"][0]
            saved = save_case(database, "capture-hash", finding, "Investigating", "Checking evidence.")
            self.assertEqual(saved["status"], "Investigating")
            updated = save_case(database, "capture-hash", finding, "Closed", "Reviewed and closed.")
            self.assertEqual(saved["case_id"], updated["case_id"])
            self.assertEqual(get_case(database, "capture-hash", finding["finding_id"])["status"], "Closed")
            self.assertEqual(len(list_cases(database, "capture-hash")), 1)

class PublicCaptureTests(unittest.TestCase):
    def test_published_syn_flood_excerpt_is_analyzable(self):
        capture = ROOT / "data" / "tcp_syn_lab_attack_sample.pcap"
        result = analyze_pcap(capture.read_bytes())
        self.assertEqual(result["packet_count"], 100_000)
        self.assertIn("TCP", result["protocols"]["protocol"].tolist())
        self.assertTrue(any(item["category"] == "Traffic volume" for item in result["findings"]))

if __name__ == "__main__":
    unittest.main()
