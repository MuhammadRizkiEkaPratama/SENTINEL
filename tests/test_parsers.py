"""Unit tests for turning OpenSSH log lines into events."""

import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analyzer"))
from parsers import parse_line, parse_timestamp  # noqa: E402


class ParseLineTest(unittest.TestCase):
    def assertEvent(self, line, **expected):
        event = parse_line(line, year=2026)
        self.assertIsNotNone(event, line)
        for field, value in expected.items():
            self.assertEqual(event[field], value, field)

    def test_failed_password(self):
        self.assertEvent(
            "Dec  9 10:01:22 lab sshd[812]: Failed password for root "
            "from 203.0.113.7 port 4242 ssh2",
            type="failed", user="root", ip="203.0.113.7", method="password", count=1,
            time=datetime(2026, 12, 9, 10, 1, 22),
        )

    def test_failed_publickey_for_invalid_user(self):
        self.assertEvent(
            "Dec  9 10:01:23 lab sshd[813]: Failed publickey for invalid user git "
            "from 203.0.113.7 port 4243 ssh2: RSA SHA256:abc",
            type="failed", user="git", method="publickey",
        )

    def test_accepted_publickey(self):
        self.assertEvent(
            "Dec  9 10:02:00 lab sshd[814]: Accepted publickey for admin from 192.0.2.30 "
            "port 50003 ssh2: ED25519 SHA256:xyz",
            type="accepted", user="admin", ip="192.0.2.30", method="publickey",
        )

    def test_invalid_user(self):
        self.assertEvent(
            "Dec  9 10:03:00 lab sshd[815]: Invalid user oracle from 198.51.100.4 port 5000",
            type="invalid_user", user="oracle", ip="198.51.100.4", method=None,
        )

    def test_connection_closed_before_login(self):
        self.assertEvent(
            "Dec  9 10:04:00 lab sshd[816]: Connection closed by authenticating user ubuntu "
            "198.51.100.4 port 5001 [preauth]",
            type="preauth_disconnect", user="ubuntu", ip="198.51.100.4",
        )

    def test_openssh_10_session_process(self):
        self.assertEvent(
            "2026-12-09T19:53:14.947609+07:00 lab sshd-session[24484]: Failed password for "
            "invalid user admin from 127.0.0.1 port 57020 ssh2",
            type="failed", user="admin", ip="127.0.0.1", method="password",
        )

    def test_connection_closed_by_invalid_user(self):
        self.assertEvent(
            "2026-12-09T19:53:17.153988+07:00 lab sshd-session[24484]: Connection closed by "
            "invalid user admin 127.0.0.1 port 57020 [preauth]",
            type="preauth_disconnect", user="admin", ip="127.0.0.1",
        )

    def test_repeated_message_keeps_its_count(self):
        self.assertEvent(
            "Dec  9 10:05:00 lab sshd[817]: message repeated 3 times: "
            "[ Failed password for root from 203.0.113.7 port 4244 ssh2]",
            type="failed", user="root", count=3,
        )

    def test_iso_timestamp(self):
        self.assertEvent(
            "2026-12-09T10:01:22.123456+07:00 lab sshd[818]: Failed password for root "
            "from 203.0.113.7 port 4245 ssh2",
            time=datetime(2026, 12, 9, 10, 1, 22, 123456),
        )

    def test_unreadable_timestamp_keeps_the_event(self):
        self.assertEvent(
            "garbage sshd[819]: Failed password for root from 203.0.113.7 port 4246 ssh2",
            type="failed", time=None,
        )

    def test_unsupported_lines_are_ignored(self):
        for line in [
            "Dec  9 10:06:00 lab CRON[900]: pam_unix(cron:session): session opened for user root",
            # The matching "Failed password" line already records this attempt.
            "Dec  9 10:06:01 lab sshd[820]: pam_unix(sshd:auth): authentication failure; "
            "logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.7  user=root",
        ]:
            with self.subTest(line=line):
                self.assertIsNone(parse_line(line))


class SyslogYearTest(unittest.TestCase):
    NEW_YEAR = datetime(2027, 1, 1, 0, 5)

    def test_explicit_year_is_used(self):
        self.assertEqual(
            parse_timestamp("Dec 31 23:59:00 lab sshd[1]: x", year=2020),
            datetime(2020, 12, 31, 23, 59),
        )

    def test_date_still_to_come_belongs_to_last_year(self):
        self.assertEqual(
            parse_timestamp("Dec 31 23:59:00 lab sshd[1]: x", now=self.NEW_YEAR),
            datetime(2026, 12, 31, 23, 59),
        )

    def test_past_date_belongs_to_this_year(self):
        self.assertEqual(
            parse_timestamp("Jan  1 00:01:00 lab sshd[1]: x", now=self.NEW_YEAR),
            datetime(2027, 1, 1, 0, 1),
        )

    def test_february_29_finds_the_leap_year(self):
        self.assertEqual(
            parse_timestamp("Feb 29 10:00:00 lab sshd[1]: x", now=datetime(2029, 1, 10)),
            datetime(2028, 2, 29, 10, 0),
        )


if __name__ == "__main__":
    unittest.main()
