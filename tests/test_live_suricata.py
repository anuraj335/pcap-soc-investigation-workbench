import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from live_suricata import read_eve_events, summarize_event


class LiveSuricataTests(unittest.TestCase):
    def test_reads_valid_jsonl_and_skips_bad_lines(self):
        event = {"timestamp": "2026-01-01T00:00:00.000000+0000", "event_type": "alert",
                 "src_ip": "192.0.2.5", "dest_ip": "198.51.100.2",
                 "alert": {"signature": "Example test rule", "severity": 2}}
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve.json"
            path.write_text("{bad json}\n" + json.dumps(event) + "\n", encoding="utf-8")
            actual = read_eve_events(path)
        self.assertEqual(len(actual), 1)
        summary = summarize_event(actual[0])
        self.assertEqual(summary["event_type"], "alert")
        self.assertEqual(summary["signature"], "Example test rule")
        self.assertEqual(summary["source"], "192.0.2.5")

    def test_missing_log_is_empty(self):
        self.assertEqual(read_eve_events("/definitely/not/here/eve.json"), [])

    def test_reader_discards_partial_first_record_when_tail_is_bounded(self):
        first = {"event_type": "flow", "id": "first"}
        second = {"event_type": "alert", "id": "second"}
        data = json.dumps(first) + "\n" + json.dumps(second) + "\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "eve.json"
            path.write_text(data, encoding="utf-8")
            events = read_eve_events(path, max_bytes=50)
        self.assertEqual(events[-1]["id"], "second")


if __name__ == "__main__":
    unittest.main()
