"""Unit tests for turning OpenSSH log lines into events."""

import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analyzer"))
from parsers import parse_line  # noqa: E402


class ParseLineTest(unittest.TestCase):
    def assertEvent(self, line, **expected):
        event = parse_line(line)
        self.assertIsNotNone(event, line)
        for field, value in expected.items():
            self.assertEqual(event[field], value, field)

    def test_failed_password(self):
        self.assertEvent(
            "Dec  9 10:01:22 lab sshd[812]: Failed password for root "
            "from 203.0.113.7 port 4242 ssh2",
            type="failed", user="root", ip="203.0.113.7", method="password", count=1,
            time=datetime(2000, 12, 9, 10, 1, 22),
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


if __name__ == "__main__":
    unittest.main()
