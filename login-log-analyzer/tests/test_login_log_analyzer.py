import tempfile
import unittest
from pathlib import Path

from login_log_analyzer import analyze_logs, parse_log_line


class LoginLogAnalyzerTests(unittest.TestCase):
    def test_parse_valid_failed_login(self):
        record = parse_log_line(
            "2026-12-04 10:31:12 user=admin ip=203.0.113.25 Failed login"
        )
        self.assertIsNotNone(record)
        self.assertEqual(record["username"], "admin")
        self.assertEqual(record["ip"], "203.0.113.25")
        self.assertEqual(record["state"], "Failed")

    def test_reject_invalid_ip(self):
        record = parse_log_line(
            "2026-12-04 10:31:12 user=admin ip=999.999.999.999 Failed login"
        )
        self.assertIsNone(record)

    def test_reports_are_created(self):
        with tempfile.TemporaryDirectory() as temp_dir:
            root = Path(temp_dir)
            log_file = root / "input.log"
            output_dir = root / "reports"
            log_file.write_text(
                "2026-12-04 10:00:00 user=admin ip=203.0.113.25 Failed login\n"
                "2026-12-04 10:01:00 user=admin ip=203.0.113.25 Failed login\n"
                "2026-12-04 10:02:00 user=admin ip=203.0.113.25 Failed login\n",
                encoding="utf-8",
            )

            report = analyze_logs(log_file, output_dir)

            self.assertEqual(report["summary"]["total_failed_logins"], 3)
            self.assertEqual(len(report["suspicious_ips"]), 1)
            self.assertTrue((output_dir / "report.json").exists())
            self.assertTrue((output_dir / "report.csv").exists())
            self.assertTrue((output_dir / "result_log.txt").exists())


if __name__ == "__main__":
    unittest.main()
