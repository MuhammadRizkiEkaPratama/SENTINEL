"""Regression tests: the analyzer must keep the behaviour of the Phase 1 version."""

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ANALYZER = ROOT / "analyzer" / "analyzer.py"
FIXTURES = ROOT / "tests" / "fixtures"
SAMPLES = ["sample_auth", "sample_correlation"]


def run_analyzer(*args):
    # The fixtures were recorded with year 2000. Pin it so today's date
    # cannot change the output. --verbose keeps every line in the golden files.
    return subprocess.run(
        [sys.executable, str(ANALYZER), *args, "--year", "2000", "--verbose"],
        capture_output=True, text=True,
    )


class Phase1Regression(unittest.TestCase):
    def test_text_output_unchanged(self):
        for name in SAMPLES:
            with self.subTest(log=name):
                result = run_analyzer(str(FIXTURES / f"{name}.log"))
                expected = (FIXTURES / f"{name}.expected.txt").read_text(encoding="utf-8")
                self.assertEqual(result.stdout, expected)
                # Both samples contain a HIGH finding.
                self.assertEqual(result.returncode, 1, result.stderr)

    def test_json_report_unchanged(self):
        for name in SAMPLES:
            with self.subTest(log=name), tempfile.TemporaryDirectory() as tmp:
                report = Path(tmp) / "report.json"
                run_analyzer(str(FIXTURES / f"{name}.log"), "--output", str(report))
                golden = FIXTURES / f"{name}.expected.json"
                expected = json.loads(golden.read_text(encoding="utf-8"))
                self.assertEqual(json.loads(report.read_text(encoding="utf-8")), expected)


if __name__ == "__main__":
    unittest.main()
