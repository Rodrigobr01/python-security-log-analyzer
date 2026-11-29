
import unittest
import csv
import subprocess
import sys
import tempfile
import shutil

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent


class TestSecurityAnalyzer(unittest.TestCase):

    @classmethod
    def setUpClass(cls):

        # Ambiente isolado para os testes
        cls.temp = tempfile.TemporaryDirectory()
        cls.root = Path(cls.temp.name)

        (cls.root / "src").mkdir()
        (cls.root / "logs").mkdir()

        shutil.copy2(
            BASE_DIR / "src" / "analyzer.py",
            cls.root / "src" / "analyzer.py"
        )

        shutil.copy2(
            BASE_DIR / "logs" / "access.log",
            cls.root / "logs" / "access.log"
        )

        cls.result = subprocess.run(
            [
                sys.executable,
                str(cls.root / "src" / "analyzer.py")
            ],
            capture_output=True,
            text=True,
            check=True
        )

        cls.output = cls.result.stdout

        cls.report = (
            cls.root / "reports" / "security_report.csv"
        )

        with cls.report.open(
            encoding="utf-8-sig",
            newline=""
        ) as file:

            cls.rows = list(
                csv.DictReader(file, delimiter=";")
            )

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def test_total_events(self):
        self.assertIn(
            "Total de eventos: 13",
            self.output
        )

    def test_successful_logins(self):
        self.assertIn(
            "Logins com sucesso: 3",
            self.output
        )

    def test_failed_logins(self):
        self.assertIn(
            "Falhas de login: 10",
            self.output
        )

    def test_invalid_records(self):
        self.assertIn(
            "Linhas invalidas: 4",
            self.output
        )

    def test_security_alerts(self):
        self.assertIn(
            "Total de alertas: 2",
            self.output
        )

    def test_csv_report(self):
        self.assertTrue(self.report.exists())
        self.assertEqual(len(self.rows), 5)

    def test_suspicious_ips(self):

        suspicious = {
            row["Endereco IP"]
            for row in self.rows
            if row["Classificacao"] == "SUSPEITO"
        }

        self.assertEqual(
            suspicious,
            {"192.168.1.15", "192.168.1.30"}
        )

    def test_csv_totals(self):

        successes = sum(
            int(row["Logins com sucesso"])
            for row in self.rows
        )

        failures = sum(
            int(row["Falhas de login"])
            for row in self.rows
        )

        self.assertEqual(successes, 3)
        self.assertEqual(failures, 10)


if __name__ == "__main__":
    unittest.main()
