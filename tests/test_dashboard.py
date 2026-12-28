from collections import Counter
import http.client
from http.server import ThreadingHTTPServer
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from src.analyzer import generate_report
from src.dashboard import FIELDS, load_report, summarize, render, csv_bytes, handler_for


class DashboardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.report = Path(self.temp.name) / "report.csv"
        generate_report(self.report, Counter({"192.0.2.1": 2}),
                        Counter({"192.0.2.10": 5}), {"192.0.2.10"})

    def test_validated_metrics(self):
        rows = load_report(self.report)
        self.assertEqual(summarize(rows)["alerts"], 1)
        self.assertEqual(summarize(rows)["total"], 7)
        self.assertEqual(summarize([])["rate"], 0)

    def test_filter_and_escape(self):
        rows = load_report(self.report)
        self.assertIn("192.0.2.10", render(rows))
        self.assertNotIn("<td>192.0.2.1</td>", render(rows, "SUSPEITO"))
        with self.assertRaises(ValueError):
            render(rows, "INVALID")
        x = dict(rows[0])
        x[FIELDS[0]] = "<script>alert(1)</script>"
        self.assertNotIn("<script>", render([x]))
        self.assertIn("&lt;script&gt;", render([x]))

    def test_csv_roundtrip(self):
        rows = load_report(self.report)
        self.report.write_bytes(csv_bytes(rows))
        self.assertEqual(load_report(self.report), rows)

    def test_invalid_header(self):
        self.report.write_text("unexpected\n")
        with self.assertRaises(ValueError):
            load_report(self.report)

    def test_invalid_count(self):
        self.report.write_text(";".join(FIELDS) + "\n192.0.2.1;-1;1;NORMAL;2026-01-01 00:00:00\n")
        with self.assertRaises(ValueError):
            load_report(self.report)

    def test_invalid_ip_and_scope(self):
        for ip in ("<script>", "fe80::1%eth0"):
            with self.subTest(ip=ip):
                self.report.write_text(";".join(FIELDS) + f"\n{ip};0;1;NORMAL;2026-01-01 00:00:00\n")
                with self.assertRaises(ValueError):
                    load_report(self.report)

    def test_bounds_and_classification(self):
        with patch("src.dashboard.MAX_BYTES", 1):
            with self.assertRaises(ValueError):
                load_report(self.report)
        with patch("src.dashboard.MAX_ROWS", 1):
            with self.assertRaises(ValueError):
                load_report(self.report)
        self.report.write_text(";".join(FIELDS) + "\n192.0.2.1;1;1;WRONG;2026-01-01 00:00:00\n")
        with self.assertRaises(ValueError):
            load_report(self.report)

    def test_http_routes_and_security_headers(self):
        server = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(self.report))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        def get(path):
            client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=3)
            try:
                client.request("GET", path)
                response = client.getresponse()
                return response.status, dict(response.getheaders()), response.read()
            finally:
                client.close()
        status, headers, body = get("/")
        self.assertEqual(status, 200)
        self.assertIn(b"Security Operations Dashboard", body)
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(get("/health")[0], 200)
        self.assertEqual(get("/?status=SUSPEITO")[0], 200)
        self.assertEqual(get("/?status=other")[0], 400)
        self.assertEqual(get("/?x=1")[0], 400)
        self.assertEqual(get("/../secret")[0], 404)
        self.assertEqual(get("/report.csv")[1]["Content-Disposition"], 'attachment; filename="security_report.csv"')
        self.report.unlink()
        self.assertEqual(get("/")[0], 503)
