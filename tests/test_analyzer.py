"""Command-line tests: options, time filters, and error messages."""

import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ANALYZER = Path(__file__).resolve().parent.parent / "analyzer" / "analyzer.py"

# Six failures from one IP, two minutes apart: 10:00 to 10:10.
SLOW_ATTACK = "".join(
    f"Dec  9 10:{minute:02d}:00 lab sshd[1]: Failed password for root "
    f"from 203.0.113.7 port {minute} ssh2\n"
    for minute in range(0, 12, 2)
)


def run_analyzer(log_text, *options):
    with tempfile.TemporaryDirectory() as tmp:
        log_path = Path(tmp) / "auth.log"
        log_path.write_text(log_text, encoding="utf-8")
        return subprocess.run(
            [sys.executable, str(ANALYZER), str(log_path), "--year", "2026", *options],
            capture_output=True, text=True,
        )


class WindowTest(unittest.TestCase):
    def test_default_window_misses_a_slow_attack(self):
        self.assertIn("3 failed logins", run_analyzer(SLOW_ATTACK).stdout)

    def test_wider_window_catches_it(self):
        result = run_analyzer(SLOW_ATTACK, "--window", "10")
        self.assertIn("[HIGH] T1110.001 203.0.113.7: 6 failed logins", result.stdout)


class TimeRangeTest(unittest.TestCase):
    def test_since_and_until_keep_only_events_inside(self):
        result = run_analyzer(
            SLOW_ATTACK, "--since", "2026-12-09 10:02", "--until", "2026-12-09 10:06"
        )
        self.assertIn("Failed logins: 2", result.stdout)
        self.assertIn("Events outside --since/--until: 4", result.stdout)

    def test_until_with_only_a_date_includes_that_whole_day(self):
        result = run_analyzer(SLOW_ATTACK, "--until", "2026-12-09")
        self.assertIn("Failed logins: 6", result.stdout)


class BadOptionTest(unittest.TestCase):
    def test_bad_options_exit_with_a_clear_message(self):
        cases = [
            (["--window", "0"], "--window must be at least 1 minute"),
            (["--since", "yesterday"], "invalid time 'yesterday'"),
            (["--since", "2026-12-10", "--until", "2026-12-09"], "--since must be earlier"),
        ]
        for options, message in cases:
            with self.subTest(options=options):
                result = run_analyzer(SLOW_ATTACK, *options)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
