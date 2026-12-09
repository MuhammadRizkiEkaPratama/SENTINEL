"""Find suspicious patterns in parsed SSH login events."""

from bisect import bisect_left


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


def rate_failures_by_ip(failure_times_by_ip, threshold, window):
    """Give each IP a severity based on its busiest window of failed logins."""
    ratings = []
    for ip_address, timestamps in sorted(failure_times_by_ip.items()):
        peak = peak_failures_in_window(timestamps, window)
        if peak >= threshold:
            severity, reason = "HIGH", "failure threshold reached"
        elif peak >= 2:
            severity, reason = "MEDIUM", "repeated failures below the threshold"
        else:
            severity, reason = "INFO", "isolated failure within the window"
        ratings.append(
            {"ip": ip_address, "peak_failures": peak, "severity": severity, "reason": reason}
        )
    return ratings


def find_success_after_failures(failure_times_by_ip, successes_by_ip, threshold, window):
    """List successful logins that followed a qualifying series of failures."""
    alerts = []
    for ip_address, successes in sorted(successes_by_ip.items()):
        failures = failure_times_by_ip.get(ip_address, [])
        matches = correlate_logins(failures, successes, threshold, window)
        for accepted_at, username, count in matches:
            alerts.append({
                "ip": ip_address,
                "username": username,
                "accepted_at_syslog": accepted_at.strftime("%b %d %H:%M:%S"),
                "preceding_failures": count,
                "severity": "HIGH",
                "reason": "successful login after the failure threshold was reached",
            })
    return alerts
