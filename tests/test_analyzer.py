"""Command-line tests: options, input files, and error messages."""

import csv
import gzip
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ANALYZER = Path(__file__).resolve().parent.parent / "analyzer" / "analyzer.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"

# Six failures from one IP, two minutes apart: 10:00 to 10:10.
SLOW_ATTACK = "".join(
    f"Dec  9 10:{minute:02d}:00 lab sshd[1]: Failed password for root "
    f"from 203.0.113.7 port {minute} ssh2\n"
    for minute in range(0, 12, 2)
)


def run_analyzer(*args, stdin=None):
    return subprocess.run(
        [sys.executable, str(ANALYZER), *args, "--year", "2026"],
        input=stdin, capture_output=True, text=True,
    )


class AnalyzerTestCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def write_log(self, name, text):
        path = self.folder / name
        if name.endswith(".gz"):
            with gzip.open(path, "wt", encoding="utf-8") as log_file:
                log_file.write(text)
        else:
            path.write_text(text, encoding="utf-8")
        return str(path)


class WindowTest(AnalyzerTestCase):
    def test_default_window_misses_a_slow_attack(self):
        result = run_analyzer(self.write_log("auth.log", SLOW_ATTACK))
        self.assertIn("3 failed logins", result.stdout)

    def test_wider_window_catches_it(self):
        result = run_analyzer(self.write_log("auth.log", SLOW_ATTACK), "--window", "10")
        self.assertIn("[HIGH] T1110.001 203.0.113.7: 6 failed logins", result.stdout)


class TimeRangeTest(AnalyzerTestCase):
    def test_since_and_until_keep_only_events_inside(self):
        result = run_analyzer(
            self.write_log("auth.log", SLOW_ATTACK),
            "--since", "2026-12-09 10:02", "--until", "2026-12-09 10:06",
        )
        self.assertIn("Failed logins: 2", result.stdout)
        self.assertIn("Events outside --since/--until: 4", result.stdout)

    def test_until_with_only_a_date_includes_that_whole_day(self):
        log_path = self.write_log("auth.log", SLOW_ATTACK)
        for day in ("2026-12-09", "20261209"):
            with self.subTest(day):
                result = run_analyzer(log_path, "--until", day)
                self.assertIn("Failed logins: 6", result.stdout)


class AllowTest(AnalyzerTestCase):
    def test_allowed_addresses_are_not_rated(self):
        log_path = self.write_log("auth.log", SLOW_ATTACK)
        for network in ("203.0.113.7", "203.0.113.0/24", "203.0.113.200/24"):
            with self.subTest(network):
                result = run_analyzer(log_path, "--window", "10", "--allow", network)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Events from --allow networks: 6", result.stdout)
                self.assertIn("No IP reached the threshold.", result.stdout)

    def test_other_addresses_are_still_rated(self):
        result = run_analyzer(
            self.write_log("auth.log", SLOW_ATTACK), "--window", "10",
            "--allow", "203.0.113.8", "--allow", "2001:db8::/32",
        )
        self.assertIn("[HIGH] T1110.001 203.0.113.7: 6 failed logins", result.stdout)


class InputTest(AnalyzerTestCase):
    def test_rotated_logs_are_read_as_one(self):
        # logrotate keeps the newest lines in auth.log and older ones in auth.log.1.gz.
        lines = SLOW_ATTACK.splitlines(keepends=True)
        result = run_analyzer(
            self.write_log("auth.log", "".join(lines[3:])),
            self.write_log("auth.log.1.gz", "".join(lines[:3])),
            "--window", "10",
        )
        self.assertIn("[HIGH] T1110.001 203.0.113.7: 6 failed logins", result.stdout)

    def test_bad_bytes_from_other_programs_do_not_stop_the_analysis(self):
        log_path = self.folder / "auth.log"
        log_path.write_bytes(b"Dec  9 09:59:00 lab sudo: \xff\xfe broken\n" + SLOW_ATTACK.encode())
        result = run_analyzer(str(log_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Failed logins: 6", result.stdout)

    def test_real_openssh_10_log(self):
        # Recorded on Ubuntu 26.04 (OpenSSH 10.2): six wrong passwords for six usernames.
        result = run_analyzer(str(FIXTURES / "openssh10_spraying.log"))
        self.assertIn("[HIGH] T1110.003 127.0.0.1: 6 failed logins, 6 usernames", result.stdout)

    def test_dash_reads_standard_input(self):
        result = run_analyzer("-", stdin=SLOW_ATTACK)
        self.assertIn("Failed logins: 6", result.stdout)

    def test_unreadable_input_names_the_file(self):
        not_compressed = self.folder / "plain.gz"
        not_compressed.write_text("Dec  9 10:00:00 lab sshd[1]: x\n", encoding="utf-8")
        cases = [
            (self.folder / "missing.log", "No such file or directory"),
            (not_compressed, "Not a gzipped file"),
        ]
        for path, message in cases:
            with self.subTest(file=path.name):
                result = run_analyzer(str(path))
                self.assertEqual(result.returncode, 2)
                self.assertIn(f"Error reading {path}: {message}", result.stderr)


def failures(ip_address, count):
    return "".join(
        f"Dec  9 10:00:{second:02d} lab sshd[1]: Failed password for root "
        f"from {ip_address} port 22 ssh2\n"
        for second in range(count)
    )


@unittest.skipIf(os.geteuid() == 0, "root can read any file")
class PermissionTest(AnalyzerTestCase):
    def test_unreadable_log_suggests_sudo(self):
        path = self.write_log("auth.log", SLOW_ATTACK)
        Path(path).chmod(0)
        result = run_analyzer(path)
        self.assertEqual(result.returncode, 2)
        self.assertIn(f"Error reading {path}: Permission denied (try sudo)", result.stderr)


class OutputTest(AnalyzerTestCase):
    def setUp(self):
        super().setUp()
        self.log_path = self.write_log(
            "auth.log",
            failures("192.0.2.1", 1) + failures("192.0.2.2", 3) + failures("192.0.2.3", 2),
        )

    def test_csv_lists_every_ip_most_severe_first(self):
        csv_path = self.folder / "ratings.csv"
        result = run_analyzer(self.log_path, "--csv", str(csv_path))
        self.assertIn(f"CSV report saved to: {csv_path}", result.stdout)
        with csv_path.open(newline="", encoding="utf-8") as csv_file:
            rows = list(csv.DictReader(csv_file))
        self.assertEqual(
            [(row["ip"], row["severity"], row["peak_failures"]) for row in rows],
            [("192.0.2.2", "MEDIUM", "3"), ("192.0.2.3", "MEDIUM", "2"),
             ("192.0.2.1", "INFO", "1")],
        )
        self.assertEqual(rows[0]["reason"], "repeated failures below the threshold")

    def test_csv_write_error_exits_2(self):
        result = run_analyzer(self.log_path, "--csv", str(self.folder))
        self.assertEqual(result.returncode, 2)
        self.assertIn("Error writing CSV report: output path must point to a regular file",
                      result.stderr)

    def test_blocklist_has_ufw_commands_for_high_ips_only(self):
        attack = self.write_log(
            "attack.log", failures("198.51.100.1", 6) + failures("192.0.2.2", 3)
        )
        blocklist = self.folder / "block.sh"
        result = run_analyzer(attack, "--blocklist", str(blocklist))
        self.assertIn(f"Blocklist saved to: {blocklist}", result.stdout)
        lines = blocklist.read_text(encoding="utf-8").splitlines()
        self.assertEqual(lines[0], "#!/bin/sh")
        self.assertEqual(
            [line for line in lines if not line.startswith("#")],
            ["ufw prepend deny from 198.51.100.1 comment 'SENTINEL T1110.001'"],
        )

    def test_blocklist_never_puts_log_text_into_a_command(self):
        # With UseDNS on, sshd logs the host name that the attacker's own DNS returns.
        attack = self.write_log(
            "attack.log", failures("evil.example;reboot", 6) + failures("127.0.0.1", 6)
        )
        blocklist = self.folder / "block.sh"
        run_analyzer(attack, "--blocklist", str(blocklist))
        text = blocklist.read_text(encoding="utf-8")
        self.assertNotIn("\nufw", text)
        self.assertIn("# Skipped evil.example;reboot: not an IP address\n", text)
        self.assertIn("# Skipped 127.0.0.1: loopback address", text)

    def test_blocklist_without_high_ips_blocks_nothing(self):
        blocklist = self.folder / "block.sh"
        run_analyzer(self.log_path, "--blocklist", str(blocklist))
        self.assertIn("# No HIGH IP to block.\n", blocklist.read_text(encoding="utf-8"))

    def test_events_are_printed_only_with_verbose(self):
        event_line = "Failed SSH login: user=root, ip=192.0.2.2"
        self.assertNotIn(event_line, run_analyzer(self.log_path).stdout)
        self.assertIn(event_line, run_analyzer(self.log_path, "--verbose").stdout)

    def test_top_lists_the_largest_counts_first(self):
        result = run_analyzer(self.log_path, "--top", "2")
        self.assertIn(
            "Failed logins by IP:\n  192.0.2.2: 3\n  192.0.2.3: 2\n"
            "  ... 1 more (raise --top to list them)\n",
            result.stdout,
        )

    def test_isolated_failures_are_counted_not_listed(self):
        result = run_analyzer(self.log_path)
        self.assertNotIn("[INFO]", result.stdout)
        self.assertIn("1 IP with one isolated failure (use --verbose", result.stdout)
        self.assertIn("[INFO] 192.0.2.1", run_analyzer(self.log_path, "-v").stdout)

    def test_ratings_start_with_the_most_severe(self):
        attack = self.write_log(
            "attack.log", failures("192.0.2.9", 1) + failures("198.51.100.1", 6)
        )
        lines = run_analyzer(attack, "-v").stdout.splitlines()
        ratings = [line for line in lines if line.startswith("  [")]
        self.assertTrue(ratings[0].startswith("  [HIGH]"), ratings)


class ExitCodeTest(AnalyzerTestCase):
    def test_exit_code_tells_scripts_what_was_found(self):
        cases = [
            ("no HIGH finding", failures("192.0.2.1", 2), 0),
            ("password guessing", failures("192.0.2.1", 6), 1),
            # A quiet or freshly rotated log is a normal result, not an error.
            ("only blank lines", "\n\n", 0),
        ]
        for name, text, expected in cases:
            with self.subTest(name):
                result = run_analyzer(self.write_log("auth.log", text))
                self.assertEqual(result.returncode, expected, result.stderr)


class BadOptionTest(AnalyzerTestCase):
    def test_bad_options_exit_with_a_clear_message(self):
        log_path = self.write_log("auth.log", SLOW_ATTACK)
        cases = [
            (["--window", "0"], "--window must be at least 1 minute"),
            (["--since", "yesterday"], "invalid time 'yesterday'"),
            (["--since", "2026-12-10", "--until", "2026-12-09"], "--since must be earlier"),
            (["--top", "0"], "--top must be at least 1"),
            (["--allow", "10.0.0.300"], "invalid network '10.0.0.300'"),
            (["--output", "out", "--csv", "out"], "--output, --csv, and --blocklist must be"),
            (["--csv", "out", "--blocklist", "out"], "--output, --csv, and --blocklist must be"),
        ]
        for options, message in cases:
            with self.subTest(options=options):
                result = run_analyzer(log_path, *options)
                self.assertEqual(result.returncode, 2)
                self.assertIn(message, result.stderr)


if __name__ == "__main__":
    unittest.main()
