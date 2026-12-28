from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from src.live_monitor import sample, demo


class TestLiveMonitor(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "synthetic.log"
        self.path.touch()
        self.now = datetime(2026, 1, 1, 12)

    def event(self, offset=0, status="FAILED", ip="192.0.2.10"):
        stamp = self.now + timedelta(seconds=offset)
        return f"{stamp:%Y-%m-%d %H:%M:%S} | {ip} | {status}\n"

    def test_empty(self):
        self.assertEqual(sample(self.path, now=self.now)["alert_count"], 0)

    def test_threshold(self):
        self.path.write_text(self.event() * 5)
        self.assertEqual(sample(self.path, now=self.now)["suspicious_ips"], ["192.0.2.10"])

    def test_old_and_future(self):
        self.path.write_text(self.event(-301) + self.event(1) + self.event(-300))
        self.assertEqual(sample(self.path, now=self.now)["events_in_window"], 1)

    def test_success_is_not_alert(self):
        self.path.write_text(self.event(status="SUCCESS") * 5)
        self.assertEqual(sample(self.path, now=self.now)["failed"], 0)

    def test_partial_record(self):
        self.path.write_text(self.event().rstrip("\n"))
        self.assertEqual(sample(self.path, now=self.now)["events_in_window"], 0)
        with self.path.open("a") as stream:
            stream.write("\n")
        self.assertEqual(sample(self.path, now=self.now)["events_in_window"], 1)

    def test_invalid(self):
        self.path.write_bytes(b"invalid\n\xff\n\n")
        self.assertEqual(sample(self.path, now=self.now)["invalid_records"], 2)

    def test_limits(self):
        self.path.write_text(self.event() * 2)
        with self.assertRaises(ValueError):
            sample(self.path, now=self.now, max_bytes=1)
        with self.assertRaises(ValueError):
            sample(self.path, now=self.now, max_events=1)
        with self.assertRaises(ValueError):
            sample(self.path, now=self.now, max_events=0)

    def test_truncation_and_read_only(self):
        original = self.event() * 5
        self.path.write_text(original)
        sample(self.path, now=self.now)
        self.assertEqual(self.path.read_text(), original)
        self.path.write_text("")
        self.assertEqual(sample(self.path, now=self.now)["alert_count"], 0)

    def test_demo(self):
        results = demo()
        self.assertEqual([r["alert_count"] for r in results], [0, 1, 1])
        self.assertEqual(results[-1]["invalid_records"], 1)
