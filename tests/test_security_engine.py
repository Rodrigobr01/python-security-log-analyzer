import unittest
import tempfile

from pathlib import Path
from datetime import datetime, timedelta
from collections import Counter
from unittest.mock import patch

from src.analyzer import (
    parse_log_line,
    load_logs,
    detect_suspicious_ips,
    generate_report,
    analyze_logs
)


class TestSecurityEngine(unittest.TestCase):

    def setUp(self):

        self.base_time = datetime(
            2026, 11, 29, 8, 0, 0
        )

        self.ip = "192.168.1.100"

    def create_events(self, minutes, ip=None):

        return [
            (
                self.base_time + timedelta(minutes=minute),
                ip or self.ip,
                "FAILED"
            )
            for minute in minutes
        ]

    # TESTE 1
    def test_failures_inside_window(self):

        events = self.create_events([0, 1, 2, 3, 4])

        result = detect_suspicious_ips(events)

        self.assertIn(self.ip, result)

    # TESTE 2
    def test_failures_outside_window(self):

        events = self.create_events([0, 10, 20, 30, 40])

        result = detect_suspicious_ips(events)

        self.assertNotIn(self.ip, result)

    # TESTE 3
    def test_below_threshold(self):

        events = self.create_events([0, 1, 2, 3])

        result = detect_suspicious_ips(events)

        self.assertEqual(result, set())

    # TESTE 4
    def test_exact_window_boundary(self):

        events = self.create_events([0, 1, 2, 3, 5])

        result = detect_suspicious_ips(events)

        self.assertIn(self.ip, result)

    # TESTE 5
    def test_unordered_events(self):

        events = self.create_events([4, 1, 3, 0, 2])

        result = detect_suspicious_ips(events)

        self.assertIn(self.ip, result)

    # TESTE 6
    def test_ip_isolation(self):

        events = self.create_events(
            [0, 1, 2],
            "192.168.1.101"
        )

        events += self.create_events(
            [0, 1, 2],
            "192.168.1.102"
        )

        result = detect_suspicious_ips(events)

        self.assertEqual(result, set())

    # TESTE 7
    def test_missing_log_file(self):

        with tempfile.TemporaryDirectory() as temp:

            missing_file = Path(temp) / "missing.log"

            with patch(
                "src.analyzer.LOG_FILE",
                missing_file
            ):

                with patch("sys.stderr"):

                    result = analyze_logs()

            self.assertEqual(result, 1)

    # TESTE 8
    def test_report_permission_error(self):

        with tempfile.TemporaryDirectory() as temp:

            report = Path(temp) / "security_report.csv"

            report.write_text(
                "previous report",
                encoding="utf-8"
            )

            with patch(
                "pathlib.Path.replace",
                side_effect=PermissionError(
                    "Access denied"
                )
            ):

                with self.assertRaises(PermissionError):

                    generate_report(
                        report,
                        Counter(),
                        Counter(),
                        set()
                    )

            self.assertEqual(
                report.read_text(encoding="utf-8"),
                "previous report"
            )

            self.assertEqual(
                list(Path(temp).glob("*.tmp")),
                []
            )

    # TESTE 9
    def test_empty_log_file(self):

        with tempfile.TemporaryDirectory() as temp:

            log_file = Path(temp) / "empty.log"

            log_file.write_text(
                "",
                encoding="utf-8"
            )

            events, invalid = load_logs(log_file)

            self.assertEqual(events, [])
            self.assertEqual(invalid, 0)

    # TESTE 10
    def test_ipv6_validation(self):

        event = parse_log_line(
            "2026-11-29 08:00:00 | "
            "2001:0db8::1 | FAILED"
        )

        self.assertIsNotNone(event)

        self.assertEqual(
            event[1],
            "2001:db8::1"
        )

        self.assertEqual(
            event[2],
            "FAILED"
        )


if __name__ == "__main__":
    unittest.main()
