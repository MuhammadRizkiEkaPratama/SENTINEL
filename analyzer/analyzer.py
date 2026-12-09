"""SENTINEL analyzer: read an SSH authentication log and report suspicious logins."""

import argparse
from pathlib import Path

from detections import find_success_after_failures, rate_failures_by_ip
from parsers import parse_line
from reports import (
    build_json_report,
    print_correlations,
    print_event,
    print_failure_ratings,
    print_summary,
    write_json_report,
)

DEFAULT_THRESHOLD = 5
DEFAULT_SPRAY_USERS = 5
WINDOW_MINUTES = 5
# Which summary counter each event type adds to.
SUMMARY_FIELDS = {
    "failed": "failed_logins",
    "accepted": "accepted_logins",
    "invalid_user": "standalone_invalid_user_entries",
    "preauth_disconnect": "preauth_disconnects",
}


def build_arg_parser():
    parser = argparse.ArgumentParser(description="Read an SSH log file.")
    parser.add_argument("log_file", help="Path to the log file")
    parser.add_argument(
        "--threshold",
        type=int,
        default=DEFAULT_THRESHOLD,
        help=f"Failed logins per IP in {WINDOW_MINUTES} minutes (default: %(default)s)",
    )
    parser.add_argument(
        "--spray-users",
        type=int,
        default=DEFAULT_SPRAY_USERS,
        help=f"Usernames tried by one IP in {WINDOW_MINUTES} minutes that count as "
        "password spraying (default: %(default)s)",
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
        "preauth_disconnects": 0,
        "failures_with_invalid_timestamps": 0,
        "successes_with_invalid_timestamps": 0,
    }
    failed_by_ip = {}
    failed_by_user = {}
    failures_by_ip = {}
    successes_by_ip = {}

    for line in lines:
        if not line.strip():
            continue
        summary["non_empty_lines"] += 1
        event = parse_line(line)
        if event is None:
            summary["ignored_lines"] += 1
            continue

        print_event(event)
        count, ip_address, user, timestamp = (
            event["count"], event["ip"], event["user"], event["time"]
        )
        summary[SUMMARY_FIELDS[event["type"]]] += count
        if event["type"] == "failed":
            failed_by_ip[ip_address] = failed_by_ip.get(ip_address, 0) + count
            failed_by_user[user] = failed_by_user.get(user, 0) + count
            if timestamp is None:
                summary["failures_with_invalid_timestamps"] += count
            else:
                failures_by_ip.setdefault(ip_address, []).extend([(timestamp, user)] * count)
        elif event["type"] == "accepted":
            if timestamp is None:
                summary["successes_with_invalid_timestamps"] += count
            else:
                successes_by_ip.setdefault(ip_address, []).extend([(timestamp, user)] * count)

    return {
        "summary": summary,
        "failed_by_ip": failed_by_ip,
        "failed_by_user": failed_by_user,
        "failures_by_ip": failures_by_ip,
        "successes_by_ip": successes_by_ip,
    }


def main():
    parser = build_arg_parser()
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if args.spray_users < 2:
        parser.error("--spray-users must be at least 2")
    settings = {
        "failure_threshold": args.threshold,
        "spray_user_threshold": args.spray_users,
        "window_minutes": WINDOW_MINUTES,
    }

    try:
        with open(args.log_file, encoding="utf-8") as log_file:
            log = read_log(log_file)
    except (OSError, UnicodeError) as error:
        # Report input errors as a short CLI message without a traceback.
        parser.exit(1, f"Error reading log file: {error}\n")
    summary = log["summary"]
    if summary["non_empty_lines"] == 0:
        parser.exit(1, "Error: log file has no non-empty lines.\n")

    ratings = rate_failures_by_ip(log["failures_by_ip"], settings)
    correlations = find_success_after_failures(
        log["failures_by_ip"], log["successes_by_ip"], settings
    )

    print_summary(log)
    print_failure_ratings(ratings, settings, summary["failures_with_invalid_timestamps"])
    print_correlations(correlations, settings, summary["successes_with_invalid_timestamps"])

    if args.output is not None:
        report = build_json_report(log, ratings, correlations, settings)
        try:
            write_json_report(args.output, args.log_file, report)
        except (OSError, ValueError) as error:
            parser.exit(1, f"Error writing JSON report: {error}\n")
        print(f"JSON report saved to: {args.output}")


if __name__ == "__main__":
    main()
