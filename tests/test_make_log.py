"""Tests for the synthetic log generator: its attacks must give known answers."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
MAKE_LOG = TESTS / "make_log.py"
ANALYZER = TESTS.parent / "analyzer" / "analyzer.py"


def make_log(*args):
    return subprocess.run(
        [sys.executable, str(MAKE_LOG), *args], capture_output=True, text=True
    )


class SyntheticLogTest(unittest.TestCase):
    def test_analyzer_finds_exactly_the_planted_attacks(self):
        log = make_log("--lines", "2000").stdout
        self.assertEqual(len(log.splitlines()), 2000)
        with tempfile.TemporaryDirectory() as folder:
            report_path = Path(folder) / "report.json"
            result = subprocess.run(
                [sys.executable, str(ANALYZER), "-", "--year", "2026",
                 "--output", str(report_path)],
                input=log, capture_output=True, text=True,
            )
            report = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(result.returncode, 1, result.stderr)
        high = {
            (rating["ip"], rating["mitre"])
            for rating in report["failure_severity_by_ip"] if rating["severity"] == "HIGH"
        }
        self.assertEqual(high, {
            ("203.0.113.10", "T1110.001"),
            ("203.0.113.20", "T1110.003"),
            ("203.0.113.30", "T1110.001"),
        })
        self.assertEqual(
            [(alert["ip"], alert["username"])
             for alert in report["successful_login_correlations"]],
            [("203.0.113.30", "deploy")],
        )

    def test_same_seed_gives_the_same_log(self):
        self.assertEqual(make_log("--lines", "500").stdout, make_log("--lines", "500").stdout)
        self.assertNotEqual(
            make_log("--lines", "500").stdout, make_log("--lines", "500", "--seed", "2").stdout
        )

    def test_too_few_lines_for_the_attacks_exits_2(self):
        result = make_log("--lines", "10")
        self.assertEqual(result.returncode, 2)
        self.assertIn("--lines must be at least", result.stderr)


if __name__ == "__main__":
    unittest.main()
