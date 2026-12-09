"""Unit tests for the brute-force, spraying, and correlation rules."""

import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "analyzer"))
from detections import (  # noqa: E402
    find_success_after_failures,
    peak_usernames_in_window,
    rate_failures_by_ip,
)

SETTINGS = {"failure_threshold": 5, "spray_user_threshold": 5, "window_minutes": 5}
START = datetime(2026, 12, 9, 10, 0, 0)


def attempts(*usernames, seconds_apart=10):
    """Build (time, username) failures that start at START."""
    return [
        (START + timedelta(seconds=index * seconds_apart), username)
        for index, username in enumerate(usernames)
    ]


def rating_for(failures):
    return rate_failures_by_ip({"203.0.113.7": failures}, SETTINGS)[0]


class RateFailuresTest(unittest.TestCase):
    def test_many_tries_on_one_account_is_password_guessing(self):
        rating = rating_for(attempts("root", "root", "root", "root", "root"))
        self.assertEqual((rating["severity"], rating["mitre"]), ("HIGH", "T1110.001"))

    def test_many_accounts_from_one_ip_is_password_spraying(self):
        rating = rating_for(attempts("root", "admin", "oracle", "git", "ubuntu"))
        self.assertEqual((rating["severity"], rating["mitre"]), ("HIGH", "T1110.003"))
        self.assertEqual(rating["peak_usernames"], 5)

    def test_usernames_outside_the_window_do_not_count(self):
        spread_out = attempts("root", "admin", "oracle", "git", "ubuntu", seconds_apart=120)
        rating = rating_for(spread_out)
        self.assertEqual(rating["peak_usernames"], 3)
        self.assertNotEqual(rating["mitre"], "T1110.003")

    def test_two_failures_are_medium_without_a_technique(self):
        rating = rating_for(attempts("root", "root"))
        self.assertEqual((rating["severity"], rating["mitre"]), ("MEDIUM", None))

    def test_one_failure_is_info(self):
        self.assertEqual(rating_for(attempts("root"))["severity"], "INFO")


class PeakUsernamesTest(unittest.TestCase):
    def test_repeated_usernames_count_once(self):
        window = timedelta(minutes=5)
        self.assertEqual(peak_usernames_in_window(attempts("root", "root", "admin"), window), 2)


class SuccessAfterFailuresTest(unittest.TestCase):
    def test_success_after_threshold_is_valid_accounts(self):
        failures = {"203.0.113.7": attempts("root", "root", "root", "root", "root")}
        successes = {"203.0.113.7": [(START + timedelta(minutes=1), "root")]}
        alerts = find_success_after_failures(failures, successes, SETTINGS)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["mitre"], "T1078")

    def test_success_after_few_failures_is_not_reported(self):
        failures = {"203.0.113.7": attempts("root", "root")}
        successes = {"203.0.113.7": [(START + timedelta(minutes=1), "root")]}
        self.assertEqual(find_success_after_failures(failures, successes, SETTINGS), [])


if __name__ == "__main__":
    unittest.main()
