import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from analyzer import analyze_pcap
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

    def test_report_includes_notes_and_caveat(self):
        report = make_report(self.result, "demo.pcap", "Observed synthetic DNS requests.")
        self.assertIn("Observed synthetic DNS requests.", report)
        self.assertIn("does not establish that activity is malicious", report)

if __name__ == "__main__":
    unittest.main()
