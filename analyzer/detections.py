"""Find suspicious patterns in parsed SSH login events."""

from bisect import bisect_left
from datetime import timedelta

# MITRE ATT&CK techniques: https://attack.mitre.org/techniques/T1110/
PASSWORD_GUESSING = "T1110.001"
PASSWORD_SPRAYING = "T1110.003"
VALID_ACCOUNTS = "T1078"


def peak_failures_in_window(timestamps, window):
    """Return the largest number of failures within one inclusive window."""
    ordered = sorted(timestamps)
    start = 0
    peak = 0

    for end, timestamp in enumerate(ordered):
        # Keep only attempts that still fall within the window ending here.
        while timestamp - ordered[start] > window:
            start += 1
        peak = max(peak, end - start + 1)

    return peak


def peak_usernames_in_window(attempts, window):
    """Return the most distinct usernames tried within one inclusive window."""
    ordered = sorted(attempts)
    tries_by_user = {}
    start = 0
    peak = 0

    for timestamp, username in ordered:
        tries_by_user[username] = tries_by_user.get(username, 0) + 1
        while timestamp - ordered[start][0] > window:
            old_username = ordered[start][1]
            tries_by_user[old_username] -= 1
            if tries_by_user[old_username] == 0:
                del tries_by_user[old_username]
            start += 1
        peak = max(peak, len(tries_by_user))

    return peak


def correlate_logins(failures, successes, threshold, window):
    """Match each qualifying success with unused failures from the same IP."""
    ordered_failures = sorted(failures)
    first_unused = 0
    matches = []

    for accepted_at, username in sorted(successes):
        start = max(first_unused, bisect_left(ordered_failures, accepted_at - window))
        # A syslog timestamp cannot establish order within the same second.
        end = bisect_left(ordered_failures, accepted_at)
        count = end - start
        if count >= threshold:
            matches.append((accepted_at, username, count))
            # A later success must build on a new set of failures.
            first_unused = end

    return matches


def rate_failures_by_ip(failures_by_ip, settings):
    """Give each IP a severity and, when it is an attack pattern, a MITRE technique."""
    window = timedelta(minutes=settings["window_minutes"])
    ratings = []
    for ip_address, attempts in sorted(failures_by_ip.items()):
        peak = peak_failures_in_window([timestamp for timestamp, _ in attempts], window)
        usernames = peak_usernames_in_window(attempts, window)
        # Many accounts from one source is spraying; many tries on few accounts is guessing.
        if usernames >= settings["spray_user_threshold"]:
            severity, mitre, reason = "HIGH", PASSWORD_SPRAYING, "many usernames tried"
        elif peak >= settings["failure_threshold"]:
            severity, mitre, reason = "HIGH", PASSWORD_GUESSING, "failure threshold reached"
        elif peak >= 2:
            severity, mitre, reason = "MEDIUM", None, "repeated failures below the threshold"
        else:
            severity, mitre, reason = "INFO", None, "isolated failure within the window"
        ratings.append({
            "ip": ip_address,
            "peak_failures": peak,
            "peak_usernames": usernames,
            "severity": severity,
            "mitre": mitre,
            "reason": reason,
        })
    return ratings


def find_success_after_failures(failures_by_ip, successes_by_ip, settings):
    """List successful logins that followed a qualifying series of failures."""
    window = timedelta(minutes=settings["window_minutes"])
    alerts = []
    for ip_address, successes in sorted(successes_by_ip.items()):
        failure_times = [timestamp for timestamp, _ in failures_by_ip.get(ip_address, [])]
        matches = correlate_logins(
            failure_times, successes, settings["failure_threshold"], window
        )
        for accepted_at, username, count in matches:
            alerts.append({
                "ip": ip_address,
                "username": username,
                "accepted_at_syslog": accepted_at.strftime("%b %d %H:%M:%S"),
                "preceding_failures": count,
                "severity": "HIGH",
                "mitre": VALID_ACCOUNTS,
                "reason": "successful login after the failure threshold was reached",
            })
    return alerts
