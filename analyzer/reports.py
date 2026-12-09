"""Print the analysis to the terminal and save it as JSON, CSV, or a ufw blocklist."""

import csv
import ipaddress
import json
from pathlib import Path
from tempfile import NamedTemporaryFile

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "INFO": 2}
CSV_FIELDS = ("ip", "severity", "mitre", "peak_failures", "peak_usernames", "reason")


def plural(count, noun):
    return f"{count} {noun}" if count == 1 else f"{count} {noun}s"


def print_event(event):
    user, ip_address = event["user"], event["ip"]
    if event["type"] == "failed":
        message = f"Failed SSH login: user={user}, ip={ip_address}"
    elif event["type"] == "accepted":
        message = f"Accepted SSH login: user={user}, ip={ip_address}, method={event['method']}"
    elif event["type"] == "invalid_user":
        message = f"Invalid SSH user: user={user}, ip={ip_address}"
    else:
        message = f"SSH connection closed before login: user={user}, ip={ip_address}"
    if event["count"] > 1:
        message += f" (repeated {event['count']} times)"
    print(message)


def sort_by_severity(ratings):
    return sorted(ratings, key=lambda rating: SEVERITY_ORDER[rating["severity"]])


def print_top_counts(title, counts, top):
    print(title)
    # Largest first; ties sorted by name so the order does not depend on the log.
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0]))
    for name, count in ranked[:top]:
        print(f"  {name}: {count}")
    if not ranked:
        print("  none")
    elif len(ranked) > top:
        print(f"  ... {len(ranked) - top} more (raise --top to list them)")


def describe_rating(rating):
    return (
        f"{rating['ip']}: {plural(rating['peak_failures'], 'failed login')}, "
        f"{plural(rating['peak_usernames'], 'username')} in one window ({rating['reason']})"
    )


def describe_correlation(alert):
    return (
        f"{alert['ip']}: successful login for {alert['username']} at "
        f"{alert['accepted_at'].replace('T', ' ')} after "
        f"{plural(alert['preceding_failures'], 'failed login')} (review recommended)"
    )


def print_summary(log, top):
    summary = log["summary"]
    print(f"Read {summary['non_empty_lines']} non-empty log lines.")
    if summary["ignored_lines"]:
        print(f"Ignored lines without a supported SSH login event: {summary['ignored_lines']}")
    if summary["outside_time_range"]:
        print(f"Events outside --since/--until: {summary['outside_time_range']}")
    if summary["allowed_events"]:
        print(f"Events from --allow networks: {summary['allowed_events']}")
    print()
    print("=== SSH Login Summary ===")
    print(f"Failed logins: {summary['failed_logins']}")
    print(f"Accepted logins: {summary['accepted_logins']}")
    print(f"Standalone invalid-user entries: {summary['standalone_invalid_user_entries']}")
    print(f"Connections closed before login: {summary['preauth_disconnects']}")
    print_top_counts("Failed logins by IP:", log["failed_by_ip"], top)
    print_top_counts("Failed logins by username:", log["failed_by_user"], top)
    print()


def print_failure_ratings(ratings, settings, skipped, verbose):
    print(
        f"=== Repeated SSH Failures ({settings['failure_threshold']}+ failures or "
        f"{settings['spray_user_threshold']}+ usernames from one IP "
        f"within {settings['window_minutes']} minutes) ==="
    )
    ordered = sort_by_severity(ratings)
    # A server open to the internet sees many one-off failures; list them only on request.
    shown = ordered if verbose else [rating for rating in ordered if rating["severity"] != "INFO"]
    for rating in shown:
        technique = f" {rating['mitre']}" if rating["mitre"] else ""
        print(f"  [{rating['severity']}]{technique} {describe_rating(rating)}")
    if len(shown) < len(ratings):
        hidden = plural(len(ratings) - len(shown), "IP")
        print(f"  {hidden} with one isolated failure (use --verbose to list them)")
    if not any(rating["severity"] == "HIGH" for rating in ratings):
        print("No IP reached the threshold.")
    if skipped:
        print(f"Skipped in time-window checks: {skipped} invalid timestamps.")
    print()


def print_correlations(correlations, settings, skipped):
    print(
        "=== Successful Logins After Repeated Failures "
        f"(within {settings['window_minutes']} minutes) ==="
    )
    for alert in correlations:
        print(f"  [HIGH] {alert['mitre']} {describe_correlation(alert)}")
    if not correlations:
        print("No successful login followed a qualifying series of failures.")
    if skipped:
        print(f"Skipped in correlation: {skipped} successes with invalid timestamps.")


def build_json_report(log, ratings, correlations, settings):
    return {
        "settings": {
            **settings,
            "since": settings["since"] and settings["since"].isoformat(),
            "before": settings["before"] and settings["before"].isoformat(),
            "allowed_networks": [str(network) for network in settings["allowed_networks"]],
            "timestamp_assumption": "Syslog dates use syslog_year; when it is null, the "
            "current year, or last year for dates still to come",
        },
        "summary": log["summary"],
        "failed_logins_by_ip": log["failed_by_ip"],
        "failed_logins_by_username": log["failed_by_user"],
        "failure_severity_by_ip": ratings,
        "successful_login_correlations": correlations,
    }


def write_json_report(output_path, log_files, report):
    text = json.dumps(report, indent=2, sort_keys=True) + "\n"
    write_report(output_path, log_files, lambda report_file: report_file.write(text))


def write_csv_report(output_path, log_files, ratings):
    def write_rows(report_file):
        writer = csv.DictWriter(report_file, fieldnames=CSV_FIELDS)
        writer.writeheader()
        writer.writerows(sort_by_severity(ratings))

    write_report(output_path, log_files, write_rows)


def blocklist_line(rating):
    """A ufw command for one HIGH IP, or a comment that says why it is left out."""
    try:
        address = ipaddress.ip_address(rating["ip"])
    except ValueError:
        # With UseDNS on, sshd logs a host name that the attacker's DNS chooses. Only
        # checked addresses go into a command, so log text can never run as a command.
        return f"# Skipped {rating['ip']}: not an IP address"
    if address.is_loopback:
        return f"# Skipped {address}: loopback address; blocking it would cut off this host"
    # "prepend" puts the rule above every "allow" rule, such as the one for SSH.
    return f"ufw prepend deny from {address} comment 'SENTINEL {rating['mitre']}'"


def write_blocklist(output_path, log_files, ratings):
    high = [rating for rating in ratings if rating["severity"] == "HIGH"]
    lines = [
        "#!/bin/sh",
        "# SENTINEL blocklist (dry run). Nothing has been blocked.",
        "# Review every line, then run: sudo sh THIS_FILE",
    ]
    lines += [blocklist_line(rating) for rating in high] or ["# No HIGH IP to block."]
    text = "\n".join(lines) + "\n"
    write_report(output_path, log_files, lambda report_file: report_file.write(text))


def write_report(output_path, log_files, write_content):
    """Write a complete report file without overwriting an input log."""
    if output_path.exists() and any(
        path != "-" and output_path.samefile(path) for path in log_files
    ):
        raise ValueError("output path must differ from the input logs")
    if output_path.exists() and not output_path.is_file():
        raise ValueError("output path must point to a regular file")

    # Write beside the destination so the final replace can be atomic.
    temporary_path = None
    try:
        # newline="" lets the csv module write its own line endings.
        with NamedTemporaryFile(
            mode="w", encoding="utf-8", newline="", dir=output_path.parent, delete=False
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            write_content(temporary_file)
        temporary_path.replace(output_path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
