"""SENTINEL Phase 1 — Read an SSH authentication log from a local file."""

import argparse
import json
import re
from bisect import bisect_left
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import NamedTemporaryFile


DEFAULT_THRESHOLD = 5
WINDOW_MINUTES = 5


# OpenSSH adds "invalid user" before the username for unknown accounts.
FAILED_LOGIN_PATTERN = re.compile(
    r"sshd\[\d+\]: Failed password for (?:invalid user )?"
    r"(?P<username>\S+) from (?P<ip>\S+) port \d+\b"
)
# Match both authentication methods while ignoring optional key details after the port.
ACCEPTED_LOGIN_PATTERN = re.compile(
    r"sshd\[\d+\]: Accepted (?P<method>password|publickey) for "
    r"(?P<username>\S+) from (?P<ip>\S+) port \d+\b"
)


# OpenSSH can log this separately from a later "Failed password" entry.
INVALID_USER_PATTERN = re.compile(
    r"sshd\[\d+\]: Invalid user (?P<username>\S+) from (?P<ip>\S+) port \d+\b"
)


def parse_failed_login(line):
    """Return the username and source IP for a failed SSH password login."""
    match = FAILED_LOGIN_PATTERN.search(line)
    if match is None:
        return None

    return match.group("username"), match.group("ip")


def parse_accepted_login(line):
    """Return the username, source IP, and method for a successful SSH login."""
    match = ACCEPTED_LOGIN_PATTERN.search(line)
    if match is None:
        return None

    return match.group("username"), match.group("ip"), match.group("method")


def parse_syslog_timestamp(line):
    """Parse a traditional syslog timestamp within a single calendar year."""
    fields = line.split(maxsplit=3)
    try:
        # Syslog omits the year. Use a leap year so February 29 is valid.
        return datetime.strptime("2000 " + " ".join(fields[:3]), "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def peak_failures_in_window(timestamps):
    """Return the largest number of failures within one inclusive window."""
    ordered = sorted(timestamps)
    window = timedelta(minutes=WINDOW_MINUTES)
    start = 0
    peak = 0

    for end, timestamp in enumerate(ordered):
        # Keep only attempts that still fall within the window ending here.
        while timestamp - ordered[start] > window:
            start += 1
        peak = max(peak, end - start + 1)

    return peak


def correlate_logins(failures, successes, threshold):
    """Match each qualifying success with unused failures from the same IP."""
    ordered_failures = sorted(failures)
    window = timedelta(minutes=WINDOW_MINUTES)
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


def write_json_report(output_path, log_file, report):
    """Write a complete report without overwriting the input log."""
    if output_path.exists() and output_path.samefile(log_file):
        raise ValueError("output path must differ from the input log")
    if output_path.exists() and not output_path.is_file():
        raise ValueError("output path must point to a regular file")

    # Write beside the destination so the final replace can be atomic.
    temporary_path = None
    try:
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=output_path.parent, delete=False
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            json.dump(report, temporary_file, indent=2, sort_keys=True)
            temporary_file.write("\n")
        temporary_path.replace(output_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description="Read an SSH log file.")
    parser.add_argument("log_file", help="Path to the log file")
    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help=f"Failed logins per IP in {WINDOW_MINUTES} minutes (default: %(default)s)",
    )
    parser.add_argument("--output", type=Path, help="Save the analysis to a JSON file")
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")

    line_count = 0
    failed_total = 0
    accepted_total = 0
    invalid_user_total = 0
    ignored_lines = 0
    failed_by_ip = {}
    failed_by_user = {}
    failure_times_by_ip = {}
    failures_without_timestamp = 0
    successes_by_ip = {}
    successes_without_timestamp = 0

    try:
        with open(args.log_file, encoding="utf-8") as log_file:
            for line in log_file:
                if not line.strip():
                    continue

                line_count += 1
                failed_login = parse_failed_login(line)
                if failed_login is not None:
                    username, ip_address = failed_login
                    failed_total += 1
                    failed_by_ip[ip_address] = failed_by_ip.get(ip_address, 0) + 1
                    failed_by_user[username] = failed_by_user.get(username, 0) + 1
                    timestamp = parse_syslog_timestamp(line)
                    if timestamp is None:
                        failures_without_timestamp += 1
                    else:
                        failure_times_by_ip.setdefault(ip_address, []).append(timestamp)
                    print(f"Failed SSH login: user={username}, ip={ip_address}")
                    continue

                accepted_login = parse_accepted_login(line)
                if accepted_login is not None:
                    username, ip_address, method = accepted_login
                    accepted_total += 1
                    timestamp = parse_syslog_timestamp(line)
                    if timestamp is None:
                        successes_without_timestamp += 1
                    else:
                        successes_by_ip.setdefault(ip_address, []).append((timestamp, username))
                    print(f"Accepted SSH login: user={username}, ip={ip_address}, method={method}")
                    continue

                invalid_user = INVALID_USER_PATTERN.search(line)
                if invalid_user is not None:
                    invalid_user_total += 1
                    print(
                        f"Invalid SSH user: user={invalid_user.group('username')}, "
                        f"ip={invalid_user.group('ip')}"
                    )
                    continue

                ignored_lines += 1
    except (OSError, UnicodeError) as error:
        # Report input errors as a short CLI message without a traceback.
        parser.exit(1, f"Error reading log file: {error}\n")

    if line_count == 0:
        parser.exit(1, "Error: log file has no non-empty lines.\n")

    print(f"Read {line_count} non-empty log lines.")
    if ignored_lines:
        print(f"Ignored lines without a supported SSH login event: {ignored_lines}")
    print()
    print("=== SSH Login Summary ===")
    print(f"Failed logins: {failed_total}")
    print(f"Accepted logins: {accepted_total}")
    print(f"Standalone invalid-user entries: {invalid_user_total}")

    # Sort the summary so its display order is independent of log order.
    print("Failed logins by IP:")
    for ip_address in sorted(failed_by_ip):
        print(f"  {ip_address}: {failed_by_ip[ip_address]}")

    print("Failed logins by username:")
    for username in sorted(failed_by_user):
        print(f"  {username}: {failed_by_user[username]}")
    print()
    print(
        f"=== Repeated SSH Failures ({args.threshold}+ from one IP "
        f"within {WINDOW_MINUTES} minutes) ==="
    )
    threshold_reached = False
    failure_severity = []
    for ip_address, timestamps in sorted(failure_times_by_ip.items()):
        peak = peak_failures_in_window(timestamps)
        if peak >= args.threshold:
            severity = "HIGH"
            reason = "failure threshold reached"
            threshold_reached = True
        elif peak >= 2:
            severity = "MEDIUM"
            reason = "repeated failures below the threshold"
        else:
            severity = "INFO"
            reason = "isolated failure within the window"

        failure_severity.append({
            "ip": ip_address,
            "peak_failures": peak,
            "severity": severity,
            "reason": reason,
        })
        print(f"  [{severity}] {ip_address}: {peak} failed logins in one window ({reason})")

    if not threshold_reached:
        print("No IP reached the threshold.")

    if failures_without_timestamp:
        print(f"Skipped in time-window checks: {failures_without_timestamp} invalid timestamps.")

    print()
    print(f"=== Successful Logins After Repeated Failures (within {WINDOW_MINUTES} minutes) ===")
    correlations = []
    for ip_address, successes in sorted(successes_by_ip.items()):
        matches = correlate_logins(failure_times_by_ip.get(ip_address, []), successes, args.threshold)
        for accepted_at, username, preceding_failures in matches:
            timestamp_label = accepted_at.strftime("%b %d %H:%M:%S")
            correlations.append({
                "ip": ip_address,
                "username": username,
                "accepted_at_syslog": timestamp_label,
                "preceding_failures": preceding_failures,
                "severity": "HIGH",
                "reason": "successful login after the failure threshold was reached",
            })
            print(
                f"  [HIGH] {ip_address}: successful login for {username} at {timestamp_label} "
                f"after {preceding_failures} failed logins (review recommended)"
            )

    if not correlations:
        print("No successful login followed a qualifying series of failures.")

    if successes_without_timestamp:
        print(f"Skipped in correlation: {successes_without_timestamp} successes with invalid timestamps.")

    if args.output is not None:
        report = {
            "settings": {
                "failure_threshold": args.threshold,
                "window_minutes": WINDOW_MINUTES,
                "timestamp_assumption": "Traditional syslog timestamps from one calendar year",
            },
            "summary": {
                "non_empty_lines": line_count,
                "ignored_lines": ignored_lines,
                "failed_logins": failed_total,
                "accepted_logins": accepted_total,
                "standalone_invalid_user_entries": invalid_user_total,
                "failures_with_invalid_timestamps": failures_without_timestamp,
                "successes_with_invalid_timestamps": successes_without_timestamp,
            },
            "failed_logins_by_ip": failed_by_ip,
            "failed_logins_by_username": failed_by_user,
            "failure_severity_by_ip": failure_severity,
            "successful_login_correlations": correlations,
        }
        try:
            write_json_report(args.output, args.log_file, report)
        except (OSError, ValueError) as error:
            parser.exit(1, f"Error writing JSON report: {error}\n")
        print(f"JSON report saved to: {args.output}")


if __name__ == "__main__":
    main()
