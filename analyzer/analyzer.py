"""SENTINEL analyzer: read SSH authentication logs and report suspicious logins."""

import argparse
import gzip
import ipaddress
import sys
from contextlib import nullcontext
from datetime import date, datetime, timedelta
from pathlib import Path

from detections import find_success_after_failures, rate_failures_by_ip
from parsers import parse_line
from reports import (
    build_json_report,
    print_correlations,
    print_event,
    print_failure_ratings,
    print_summary,
    write_blocklist,
    write_csv_report,
    write_json_report,
)

DEFAULT_THRESHOLD = 5
DEFAULT_SPRAY_USERS = 5
DEFAULT_WINDOW_MINUTES = 5
DEFAULT_TOP = 10
# Exit codes for scripts and cron jobs. argparse already uses 2 for bad options.
EXIT_CLEAN = 0
EXIT_HIGH_FINDINGS = 1
EXIT_ERROR = 2
EXIT_HELP = "Exit status: 0 no HIGH finding, 1 at least one HIGH finding, 2 error."
SUMMARY_KEYS = (
    "non_empty_lines",
    "ignored_lines",
    "outside_time_range",
    "allowed_events",
    "failed_logins",
    "accepted_logins",
    "standalone_invalid_user_entries",
    "preauth_disconnects",
    "failures_with_invalid_timestamps",
    "successes_with_invalid_timestamps",
)
# Which summary counter each event type adds to.
SUMMARY_FIELDS = {
    "failed": "failed_logins",
    "accepted": "accepted_logins",
    "invalid_user": "standalone_invalid_user_entries",
    "preauth_disconnect": "preauth_disconnects",
}
# Event types the detections need in time order: (timeline, counter for missing times).
TIMELINES = {
    "failed": ("failures_by_ip", "failures_with_invalid_timestamps"),
    "accepted": ("successes_by_ip", "successes_with_invalid_timestamps"),
}


def parse_cli_time(text):
    try:
        return datetime.fromisoformat(text).replace(tzinfo=None)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid time {text!r}; use YYYY-MM-DD or 'YYYY-MM-DD HH:MM'"
        ) from None


def parse_until(text):
    end = parse_cli_time(text)
    try:
        date.fromisoformat(text)
    except ValueError:
        return end
    # A date alone means "until the end of that day".
    return end + timedelta(days=1)


def parse_network(text):
    try:
        # strict=False accepts 192.168.1.10/24 and keeps the whole 192.168.1.0/24.
        return ipaddress.ip_network(text, strict=False)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"invalid network {text!r}; use an IP address or CIDR such as 192.168.1.0/24"
        ) from None


def build_arg_parser():
    parser = argparse.ArgumentParser(description="Read SSH authentication logs.", epilog=EXIT_HELP)
    parser.add_argument(
        "log_files", nargs="+", metavar="LOG_FILE",
        help="Log file to read; .gz files are decompressed, - reads standard input",
    )
    parser.add_argument(
        "--threshold", type=int, default=DEFAULT_THRESHOLD,
        help="Failed logins per IP within the window (default: %(default)s)",
    )
    parser.add_argument(
        "--spray-users", type=int, default=DEFAULT_SPRAY_USERS,
        help="Usernames tried by one IP within the window that count as "
        "password spraying (default: %(default)s)",
    )
    parser.add_argument(
        "--window", type=int, default=DEFAULT_WINDOW_MINUTES,
        help="Time window in minutes (default: %(default)s)",
    )
    parser.add_argument(
        "--year", type=int,
        help="Year for syslog timestamps, which do not record one "
        "(default: current year, or last year for dates still to come)",
    )
    parser.add_argument("--since", type=parse_cli_time, help="Only read events from this time")
    parser.add_argument(
        "--until", type=parse_until, help="Only read events up to this time or date"
    )
    parser.add_argument(
        "--allow", action="append", type=parse_network, default=[], metavar="NETWORK",
        help="Trusted IP address or CIDR network to leave out; repeat for more",
    )
    parser.add_argument(
        "--top", type=int, default=DEFAULT_TOP,
        help="IPs and usernames to list by failed logins (default: %(default)s)",
    )
    add_output_options(parser)
    return parser


def add_output_options(parser):
    parser.add_argument(
        "-v", "--verbose", action="store_true",
        help="Also print every login event and every isolated failure",
    )
    parser.add_argument("-o", "--output", type=Path, help="Save the analysis to a JSON file")
    parser.add_argument("--csv", type=Path, help="Save the rating of each IP to a CSV file")
    parser.add_argument(
        "--blocklist", type=Path,
        help="Save ufw commands that block the HIGH IPs to a file; nothing is blocked",
    )


def build_settings(parser, args):
    """Check the options and collect the ones the analysis uses."""
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    if args.spray_users < 2:
        parser.error("--spray-users must be at least 2")
    if args.window < 1:
        parser.error("--window must be at least 1 minute")
    if args.year is not None and args.year < 1:
        parser.error("--year must be a positive year")
    if args.since and args.until and args.since >= args.until:
        parser.error("--since must be earlier than --until")
    if args.top < 1:
        parser.error("--top must be at least 1")
    outputs = [path for path in (args.output, args.csv, args.blocklist) if path is not None]
    if len(set(outputs)) < len(outputs):
        parser.error("--output, --csv, and --blocklist must be different files")
    return {
        "failure_threshold": args.threshold,
        "spray_user_threshold": args.spray_users,
        "window_minutes": args.window,
        "syslog_year": args.year,
        "since": args.since,
        "before": args.until,
        "allowed_networks": args.allow,
    }


def outside_time_range(timestamp, since, before):
    if since is None and before is None:
        return False
    if timestamp is None:
        return True
    return (since is not None and timestamp < since) or (
        before is not None and timestamp >= before
    )


def is_allowed(ip_text, networks):
    try:
        address = ipaddress.ip_address(ip_text)
    except ValueError:
        # sshd logs a host name instead of an address when UseDNS is on.
        return False
    return any(address in network for network in networks)


def record_event(log, event):
    """Add one event to the counters and to its IP's timeline."""
    count, ip_address, user, timestamp = (
        event["count"], event["ip"], event["user"], event["time"]
    )
    summary = log["summary"]
    summary[SUMMARY_FIELDS[event["type"]]] += count
    if event["type"] == "failed":
        log["failed_by_ip"][ip_address] = log["failed_by_ip"].get(ip_address, 0) + count
        log["failed_by_user"][user] = log["failed_by_user"].get(user, 0) + count
    if event["type"] not in TIMELINES:
        return
    timeline, invalid_counter = TIMELINES[event["type"]]
    if timestamp is None:
        summary[invalid_counter] += count
    else:
        log[timeline].setdefault(ip_address, []).extend([(timestamp, user)] * count)


def open_log(path):
    # auth.log is shared with sudo, cron, and PAM. One bad byte from any of them
    # must not stop the analysis, so it is replaced instead of raising an error.
    if path == "-":
        sys.stdin.reconfigure(errors="replace")
        # Leave standard input open; it does not belong to this program.
        return nullcontext(sys.stdin)
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def empty_log():
    return {
        "summary": dict.fromkeys(SUMMARY_KEYS, 0),
        "failed_by_ip": {},
        "failed_by_user": {},
        "failures_by_ip": {},
        "successes_by_ip": {},
    }


def read_log(lines, settings, log, verbose):
    """Add the SSH login events in lines to the counters in log."""
    summary = log["summary"]
    for line in lines:
        if not line.strip():
            continue
        summary["non_empty_lines"] += 1
        event = parse_line(line, settings["syslog_year"])
        if event is None:
            summary["ignored_lines"] += 1
        elif outside_time_range(event["time"], settings["since"], settings["before"]):
            summary["outside_time_range"] += event["count"]
        elif is_allowed(event["ip"], settings["allowed_networks"]):
            summary["allowed_events"] += event["count"]
        else:
            if verbose:
                print_event(event)
            record_event(log, event)


def read_log_files(parser, args, settings):
    log = empty_log()
    for path in args.log_files:
        try:
            with open_log(path) as log_file:
                read_log(log_file, settings, log, args.verbose)
        except (OSError, EOFError) as error:
            # strerror is the reason alone; the full OSError message repeats the path.
            reason = getattr(error, "strerror", None) or error
            hint = " (try sudo)" if isinstance(error, PermissionError) else ""
            parser.exit(EXIT_ERROR, f"Error reading {path}: {reason}{hint}\n")
    return log


def save_reports(parser, args, report, ratings):
    saves = (
        ("JSON report", args.output, write_json_report, report),
        ("CSV report", args.csv, write_csv_report, ratings),
        ("Blocklist", args.blocklist, write_blocklist, ratings),
    )
    for kind, path, write, content in saves:
        if path is None:
            continue
        try:
            write(path, args.log_files, content)
        except (OSError, ValueError) as error:
            parser.exit(EXIT_ERROR, f"Error writing {kind}: {error}\n")
        print(f"{kind} saved to: {path}")


def main():
    parser = build_arg_parser()
    args = parser.parse_args()
    settings = build_settings(parser, args)
    log = read_log_files(parser, args, settings)
    summary = log["summary"]

    ratings = rate_failures_by_ip(log["failures_by_ip"], settings)
    correlations = find_success_after_failures(
        log["failures_by_ip"], log["successes_by_ip"], settings
    )

    print_summary(log, args.top)
    print_failure_ratings(
        ratings, settings, summary["failures_with_invalid_timestamps"], args.verbose
    )
    print_correlations(correlations, settings, summary["successes_with_invalid_timestamps"])

    report = build_json_report(log, ratings, correlations, settings)
    save_reports(parser, args, report, ratings)

    found_high = correlations or any(rating["severity"] == "HIGH" for rating in ratings)
    return EXIT_HIGH_FINDINGS if found_high else EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
