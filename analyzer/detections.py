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
