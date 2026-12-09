"""Print the analysis to the terminal and save it as JSON."""

import json
from pathlib import Path
from tempfile import NamedTemporaryFile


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


def print_summary(log):
    summary = log["summary"]
    print(f"Read {summary['non_empty_lines']} non-empty log lines.")
    if summary["ignored_lines"]:
        print(f"Ignored lines without a supported SSH login event: {summary['ignored_lines']}")
    if summary["outside_time_range"]:
        print(f"Events outside --since/--until: {summary['outside_time_range']}")
    print()
    print("=== SSH Login Summary ===")
    print(f"Failed logins: {summary['failed_logins']}")
    print(f"Accepted logins: {summary['accepted_logins']}")
    print(f"Standalone invalid-user entries: {summary['standalone_invalid_user_entries']}")
    print(f"Connections closed before login: {summary['preauth_disconnects']}")

    # Sort the summary so its display order is independent of log order.
    print("Failed logins by IP:")
    for ip_address, count in sorted(log["failed_by_ip"].items()):
        print(f"  {ip_address}: {count}")
    print("Failed logins by username:")
    for username, count in sorted(log["failed_by_user"].items()):
        print(f"  {username}: {count}")
    print()


def print_failure_ratings(ratings, settings, skipped):
    print(
        f"=== Repeated SSH Failures ({settings['failure_threshold']}+ failures or "
        f"{settings['spray_user_threshold']}+ usernames from one IP "
        f"within {settings['window_minutes']} minutes) ==="
    )
    for rating in ratings:
        technique = f" {rating['mitre']}" if rating["mitre"] else ""
        print(
            f"  [{rating['severity']}]{technique} {rating['ip']}: "
            f"{plural(rating['peak_failures'], 'failed login')}, "
            f"{plural(rating['peak_usernames'], 'username')} in one window ({rating['reason']})"
        )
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
        print(
            f"  [HIGH] {alert['mitre']} {alert['ip']}: successful login for {alert['username']} "
            f"at {alert['accepted_at_syslog']} after "
            f"{plural(alert['preceding_failures'], 'failed login')} (review recommended)"
        )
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
    """Write a complete report without overwriting an input log."""
    if output_path.exists() and any(
        path != "-" and output_path.samefile(path) for path in log_files
    ):
        raise ValueError("output path must differ from the input logs")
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
