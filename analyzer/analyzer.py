"""SENTINEL analyzer: read an SSH authentication log and report suspicious logins."""

import argparse
from datetime import timedelta
from pathlib import Path

from detections import find_success_after_failures, rate_failures_by_ip
from parsers import (
    INVALID_USER_PATTERN,
    parse_accepted_login,
    parse_failed_login,
    parse_syslog_timestamp,
)
from reports import (
    build_json_report,
    print_correlations,
    print_failure_ratings,
    print_summary,
    write_json_report,
)

DEFAULT_THRESHOLD = 5
WINDOW_MINUTES = 5


def build_arg_parser():
    parser = argparse.ArgumentParser(description="Read an SSH log file.")
    parser.add_argument("log_file", help="Path to the log file")
    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help=f"Failed logins per IP in {WINDOW_MINUTES} minutes (default: %(default)s)",
    )
    parser.add_argument("--output", type=Path, help="Save the analysis to a JSON file")
    return parser


def read_log(lines):
    """Count SSH login events and collect their timestamps by source IP."""
    summary = {
        "non_empty_lines": 0,
        "ignored_lines": 0,
        "failed_logins": 0,
        "accepted_logins": 0,
        "standalone_invalid_user_entries": 0,
        "failures_with_invalid_timestamps": 0,
        "successes_with_invalid_timestamps": 0,
    }
    failed_by_ip = {}
    failed_by_user = {}
    failure_times_by_ip = {}
    successes_by_ip = {}

    for line in lines:
        if not line.strip():
            continue
        summary["non_empty_lines"] += 1

        failed_login = parse_failed_login(line)
        if failed_login is not None:
            username, ip_address = failed_login
            summary["failed_logins"] += 1
            failed_by_ip[ip_address] = failed_by_ip.get(ip_address, 0) + 1
            failed_by_user[username] = failed_by_user.get(username, 0) + 1
            timestamp = parse_syslog_timestamp(line)
            if timestamp is None:
                summary["failures_with_invalid_timestamps"] += 1
            else:
                failure_times_by_ip.setdefault(ip_address, []).append(timestamp)
            print(f"Failed SSH login: user={username}, ip={ip_address}")
            continue

        accepted_login = parse_accepted_login(line)
        if accepted_login is not None:
            username, ip_address, method = accepted_login
            summary["accepted_logins"] += 1
            timestamp = parse_syslog_timestamp(line)
            if timestamp is None:
                summary["successes_with_invalid_timestamps"] += 1
            else:
                successes_by_ip.setdefault(ip_address, []).append((timestamp, username))
            print(f"Accepted SSH login: user={username}, ip={ip_address}, method={method}")
            continue

        invalid_user = INVALID_USER_PATTERN.search(line)
        if invalid_user is not None:
            summary["standalone_invalid_user_entries"] += 1
            print(
                f"Invalid SSH user: user={invalid_user.group('username')}, "
                f"ip={invalid_user.group('ip')}"
            )
            continue

        summary["ignored_lines"] += 1

    return {
        "summary": summary,
        "failed_by_ip": failed_by_ip,
        "failed_by_user": failed_by_user,
        "failure_times_by_ip": failure_times_by_ip,
        "successes_by_ip": successes_by_ip,
    }


def main():
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    window = timedelta(minutes=WINDOW_MINUTES)

    try:
        with open(args.log_file, encoding="utf-8") as log_file:
            log = read_log(log_file)
    except (OSError, UnicodeError) as error:
        # Report input errors as a short CLI message without a traceback.
        parser.exit(1, f"Error reading log file: {error}\n")
    summary = log["summary"]
    if summary["non_empty_lines"] == 0:
        parser.exit(1, "Error: log file has no non-empty lines.\n")

    failure_times = log["failure_times_by_ip"]
    ratings = rate_failures_by_ip(failure_times, args.threshold, window)
    correlations = find_success_after_failures(
        failure_times, log["successes_by_ip"], args.threshold, window
    )

    print_summary(log)
    print_failure_ratings(
        ratings, args.threshold, WINDOW_MINUTES, summary["failures_with_invalid_timestamps"]
    )
    print_correlations(correlations, WINDOW_MINUTES, summary["successes_with_invalid_timestamps"])

    if args.output is not None:
        report = build_json_report(log, ratings, correlations, args.threshold, WINDOW_MINUTES)
        try:
            write_json_report(args.output, args.log_file, report)
        except (OSError, ValueError) as error:
            parser.exit(1, f"Error writing JSON report: {error}\n")
        print(f"JSON report saved to: {args.output}")


if __name__ == "__main__":
    main()
