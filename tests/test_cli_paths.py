import contextlib
import io
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

from src import analyzer, live_monitor


class TestCliPaths(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.log = Path(self.temp.name) / "source.log"
        self.report = Path(self.temp.name) / "report.csv"

    def run_engine(self):
        with patch.object(analyzer, "LOG_FILE", self.log), patch.object(
            analyzer, "REPORT_FILE", self.report
        ), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
            return analyzer.analyze_logs()

    def test_engine_alert_and_success(self):
        self.log.write_text("2026-01-01 12:00:00 | 192.0.2.10 | FAILED\n" * 5)
        self.assertEqual(self.run_engine(), 0)
        self.assertIn("SUSPEITO", self.report.read_text(encoding="utf-8-sig"))

    def test_engine_clean_log(self):
        self.log.write_text("2026-01-01 12:00:00 | 192.0.2.10 | SUCCESS\n")
        self.assertEqual(self.run_engine(), 0)
        self.assertIn("NORMAL", self.report.read_text(encoding="utf-8-sig"))

    def test_engine_unicode_error(self):
        self.log.write_bytes(b"\xff")
        self.assertEqual(self.run_engine(), 1)

    def test_engine_permission_error(self):
        with patch.object(analyzer, "load_logs", side_effect=PermissionError("denied")):
            self.assertEqual(self.run_engine(), 1)

    def test_monitor_demo_cli(self):
        with patch.object(sys, "argv", ["monitor", "--demo"]), contextlib.redirect_stdout(io.StringIO()) as out:
            live_monitor.main()
        self.assertIn("alert_count", out.getvalue())

    def test_monitor_watch_cli(self):
        self.log.touch()
        with patch.object(sys, "argv", ["monitor", "--watch", str(self.log), "--samples", "1"]), contextlib.redirect_stdout(io.StringIO()) as out:
            live_monitor.main()
        self.assertIn("events_in_window", out.getvalue())

    def test_monitor_missing_file(self):
        with patch.object(sys, "argv", ["monitor", "--watch", str(self.log), "--samples", "1"]), contextlib.redirect_stdout(io.StringIO()) as out:
            live_monitor.main()
        self.assertIn('"error"', out.getvalue())
