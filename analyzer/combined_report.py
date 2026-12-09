"""Combine the host audit JSON and the SSH log JSON into one SENTINEL report."""

import argparse
import json
import sys
from pathlib import Path

from baseline import compare_audits
from reports import describe_correlation, describe_rating

EXIT_CLEAN = 0
EXIT_FINDINGS = 1
EXIT_ERROR = 2
TOP_IPS = 10

# Top-level fields each input must have, and how to make a correct file.
AUDIT_FIELDS = ("generated", "host", "summary", "results")
SSH_FIELDS = ("summary", "failure_severity_by_ip", "successful_login_correlations",
              "failed_logins_by_ip")
AUDIT_HELP = "bash auditor/auditor.sh --json --output FILE"
SSH_HELP = "python3 analyzer/analyzer.py LOG --output FILE"


def collect_findings(audit, ssh):
    """List what needs action: HIGH log alerts first, then audit warnings."""
    findings = [
        {"level": "HIGH", "id": rating["mitre"], "text": describe_rating(rating), "details": []}
        for rating in ssh["failure_severity_by_ip"]
        if rating["severity"] == "HIGH"
    ]
    findings += [
        {"level": "HIGH", "id": alert["mitre"], "text": describe_correlation(alert), "details": []}
        for alert in ssh["successful_login_correlations"]
    ]
    findings += [
        {"level": "WARNING", "id": result["id"], "text": result["message"],
         "details": result["details"]}
        for result in audit["results"]
        if result["level"] == "WARNING"
    ]
    return findings


def summary_lines(audit, ssh):
    counts = audit["summary"]
    log = ssh["summary"]
    ssh_log = (
        f"{log['non_empty_lines']} lines read, {log['failed_logins']} failed logins, "
        f"{log['accepted_logins']} accepted logins"
    )
    if log["allowed_events"]:
        ssh_log += f", {log['allowed_events']} events from --allow networks"
    host_audit = (
        f"PASS {counts['pass']}, WARNING {counts['warning']}, INFO {counts['info']}, "
        f"index {counts['hardening_index']}/100"
    )
    return host_audit, ssh_log


def exit_message(findings):
    if findings:
        return f"Exit code {EXIT_FINDINGS}: review the findings."
    return f"Exit code {EXIT_CLEAN}: no HIGH or WARNING findings."


def change_lines(audit, baseline, prefix):
    changes = compare_audits(baseline, audit)
    return [prefix + change for change in changes] or [prefix + "none"]


def render_text(audit, ssh, findings, baseline=None):
    host_audit, ssh_log = summary_lines(audit, ssh)
    lines = [
        f"SENTINEL report  host={audit['host']}  {audit['generated']}",
        "",
        f"Host audit  {host_audit}",
        f"SSH log     {ssh_log}",
        "",
        "Findings (most severe first):",
    ]
    for finding in findings:
        lines.append(f"  {'[' + finding['level'] + ']':<9} {finding['id']:<10} {finding['text']}")
        lines += [f"{'':23}{detail}" for detail in finding["details"]]
    if not findings:
        lines.append("  none")
    if baseline is not None:
        lines += ["", f"Changes since baseline ({baseline['generated']}):"]
        lines += change_lines(audit, baseline, "  ")
    lines += ["", exit_message(findings)]
    return "\n".join(lines) + "\n"


def markdown_cell(text):
    # A "|" inside a cell would end the table cell early.
    return text.replace("|", "\\|")


def render_markdown(audit, ssh, findings, baseline=None):
    host_audit, ssh_log = summary_lines(audit, ssh)
    lines = [
        "# SENTINEL report",
        "",
        f"- Host: {audit['host']}",
        f"- Generated: {audit['generated']}",
        f"- {exit_message(findings)}",
        "",
        "| Part | Result |",
        "|---|---|",
        f"| Host audit | {host_audit} |",
        f"| SSH log | {ssh_log} |",
        "",
        "## Findings",
        "",
    ]
    if findings:
        lines += ["| Level | ID | Finding |", "|---|---|---|"]
        lines += [
            f"| {finding['level']} | {finding['id']} | {markdown_cell(finding['text'])} |"
            for finding in findings
        ]
        for finding in findings:
            if finding["details"]:
                lines += ["", f"**{finding['id']}** {markdown_cell(finding['text'])}", "", "```"]
                lines += finding["details"] + ["```"]
    else:
        lines.append("No HIGH or WARNING findings.")
    if baseline is not None:
        lines += ["", f"## Changes since baseline ({baseline['generated']})", ""]
        lines += change_lines(audit, baseline, "- ")
    lines += markdown_appendix(audit, ssh)
    return "\n".join(lines) + "\n"


def markdown_appendix(audit, ssh):
    """Full audit results and the busiest source IPs, for reference."""
    lines = ["", "## Host audit results", "", "| Level | ID | Result |", "|---|---|---|"]
    lines += [
        f"| {result['level']} | {result['id']} | {markdown_cell(result['message'])} |"
        for result in audit["results"]
    ]
    ranked = sorted(ssh["failed_logins_by_ip"].items(), key=lambda item: (-item[1], item[0]))
    lines += ["", f"## Failed SSH logins by IP (top {TOP_IPS})", ""]
    if ranked:
        lines += ["| IP | Failed logins |", "|---|---|"]
        lines += [f"| {ip_address} | {count} |" for ip_address, count in ranked[:TOP_IPS]]
    else:
        lines.append("No failed logins.")
    return lines


def read_json(parser, path, kind, fields, how_to_make):
    """Load one input file and stop with exit code 2 if it is not the expected report."""
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        parser.exit(EXIT_ERROR, f"Error reading {kind} {path}: {error}\n")
    missing = [field for field in fields if not isinstance(report, dict) or field not in report]
    if missing:
        parser.exit(EXIT_ERROR, f"Error: {path} is not a valid {kind} (no \"{missing[0]}\" "
                                f"field). Make one with: {how_to_make}\n")
    return report


def save_text(parser, path, text, kind):
    try:
        path.write_text(text, encoding="utf-8")
    except OSError as error:
        parser.exit(EXIT_ERROR, f"Error writing {kind}: {error}\n")
    print(f"{kind} saved to: {path}")


def main():
    parser = argparse.ArgumentParser(description="Combine SENTINEL audit and SSH log reports.")
    parser.add_argument("audit_json", type=Path, help="JSON from auditor.sh --json")
    parser.add_argument("ssh_json", type=Path, help="JSON from analyzer.py --output")
    parser.add_argument("--markdown", type=Path, help="Also save the report as Markdown")
    parser.add_argument("--baseline", type=Path,
                        help="Audit JSON to compare with; saved from this audit if missing")
    args = parser.parse_args()

    audit = read_json(parser, args.audit_json, "host audit", AUDIT_FIELDS, AUDIT_HELP)
    ssh = read_json(parser, args.ssh_json, "SSH log report", SSH_FIELDS, SSH_HELP)
    baseline = None
    if args.baseline is not None and args.baseline.exists():
        baseline = read_json(parser, args.baseline, "baseline", AUDIT_FIELDS, AUDIT_HELP)

    findings = collect_findings(audit, ssh)
    print(render_text(audit, ssh, findings, baseline), end="")
    if args.markdown is not None:
        report = render_markdown(audit, ssh, findings, baseline)
        save_text(parser, args.markdown, report, "Markdown report")
    if args.baseline is not None and baseline is None:
        save_text(parser, args.baseline, json.dumps(audit, indent=2) + "\n", "Baseline")
    return EXIT_FINDINGS if findings else EXIT_CLEAN


if __name__ == "__main__":
    sys.exit(main())
