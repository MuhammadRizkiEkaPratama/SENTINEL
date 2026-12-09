"""Tests for the combined report and the sentinel.sh entry point."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analyzer"))
from baseline import compare_audits  # noqa: E402
from combined_report import collect_findings, render_markdown, render_text  # noqa: E402

FIXTURES = ROOT / "tests" / "fixtures"

AUDIT = {
    "generated": "2026-12-09 10:00:00",
    "host": "lab",
    "summary": {"pass": 1, "warning": 1, "info": 0, "hardening_index": 50},
    "results": [
        {"section": "ssh", "id": "SSH-01", "level": "PASS",
         "message": "PermitRootLogin is no", "details": []},
        {"section": "permissions", "id": "PERM-01", "level": "WARNING",
         "message": "World-writable files in /srv|old: 1 (first 5 listed)",
         "details": ["/srv/a|b.txt"]},
    ],
}
SSH = {
    "summary": {
        "non_empty_lines": 7, "failed_logins": 6, "accepted_logins": 1, "allowed_events": 0,
    },
    "failed_logins_by_ip": {"203.0.113.7": 6},
    "failure_severity_by_ip": [
        {"ip": "203.0.113.7", "peak_failures": 6, "peak_usernames": 1, "severity": "HIGH",
         "mitre": "T1110.001", "reason": "failure threshold reached"},
        {"ip": "192.0.2.1", "peak_failures": 2, "peak_usernames": 1, "severity": "MEDIUM",
         "mitre": None, "reason": "repeated failures below the threshold"},
    ],
    "successful_login_correlations": [
        {"ip": "203.0.113.7", "username": "deploy", "accepted_at": "2026-12-09T10:05:00",
         "preceding_failures": 6, "mitre": "T1078"},
    ],
}


class CombinedReportTest(unittest.TestCase):
    def test_findings_are_high_alerts_then_audit_warnings(self):
        findings = collect_findings(AUDIT, SSH)
        self.assertEqual(
            [(finding["level"], finding["id"]) for finding in findings],
            [("HIGH", "T1110.001"), ("HIGH", "T1078"), ("WARNING", "PERM-01")],
        )

    def test_markdown_escapes_table_pipes(self):
        markdown = render_markdown(AUDIT, SSH, collect_findings(AUDIT, SSH))
        self.assertIn("| HIGH | T1078 | 203.0.113.7: successful login for deploy", markdown)
        self.assertIn(r"| WARNING | PERM-01 | World-writable files in /srv\|old: 1", markdown)
        # Inside a code block a "|" is plain text and stays as it is.
        self.assertIn("```\n/srv/a|b.txt\n```", markdown)
        self.assertIn("| 203.0.113.7 | 6 |", markdown)

    def test_summary_shows_hardening_index(self):
        text = render_text(AUDIT, SSH, collect_findings(AUDIT, SSH))
        self.assertIn("Host audit  PASS 1, WARNING 1, INFO 0, index 50/100", text)


def audit_with(index, results):
    return {"generated": "2026-12-10 09:00:00", "host": "lab",
            "summary": {"hardening_index": index}, "results": results}


def result(level, result_id, message, details=()):
    return {"section": "test", "id": result_id, "level": level, "message": message,
            "details": list(details)}


class BaselineTest(unittest.TestCase):
    OLD = audit_with(50, [
        result("WARNING", "SSH-02", "PasswordAuthentication is yes"),
        result("INFO", "PERM-02", "SUID or SGID files in /: 2",
               ["/usr/bin/passwd", "/usr/bin/su"]),
    ])

    def test_lists_what_changed(self):
        new = audit_with(67, [
            result("PASS", "SSH-02", "PasswordAuthentication is no (keys only)"),
            result("WARNING", "USR-01", "Non-root account with UID 0: toor"),
            result("INFO", "PERM-02", "SUID or SGID files in /: 2",
                   ["/usr/bin/passwd", "/tmp/find"]),
        ])
        self.assertEqual(compare_audits(self.OLD, new), [
            "Hardening index: 50 -> 67",
            "New WARNING USR-01: Non-root account with UID 0: toor",
            "Fixed WARNING SSH-02: PasswordAuthentication is yes",
            "New in PERM-02: /tmp/find",
            "Gone from PERM-02: /usr/bin/su",
        ])

    def test_same_audit_has_no_changes(self):
        self.assertEqual(compare_audits(self.OLD, self.OLD), [])


def fake_host(folder, sshd_config):
    """Write the files the auditor reads and return the environment pointing at them."""
    files = {
        "passwd": "root:x:0:0:root:/root:/bin/bash\n",
        "group": "sudo:x:27:\n",
        "sudoers": "root ALL=(ALL:ALL) ALL\n",
        "sshd_config": sshd_config,
    }
    for name, text in files.items():
        (folder / name).write_text(text, encoding="utf-8")
    (folder / "scan").mkdir(exist_ok=True)
    return {
        **os.environ,
        # Leave out /usr/sbin so this machine's firewall tools do not change the result.
        "PATH": "/usr/bin:/bin",
        "PASSWD_FILE": str(folder / "passwd"),
        "GROUP_FILE": str(folder / "group"),
        "SUDOERS_FILE": str(folder / "sudoers"),
        "SUDOERS_DIR": str(folder / "none"),
        "SSHD_CONFIG": str(folder / "sshd_config"),
        "SSHD_CONFIG_DIR": str(folder / "none"),
        "SCAN_DIRS": str(folder / "scan"),
        "SUID_DIRS": str(folder / "scan"),
        # Missing files give INFO results, so this machine's settings do not change the result.
        "LOGIN_DEFS": str(folder / "none"),
        "SHADOW_FILE": str(folder / "none"),
        "PROC_SYS_DIR": str(folder / "none"),
    }


class SentinelScriptTest(unittest.TestCase):
    SAFE_SSH = "PermitRootLogin no\nPasswordAuthentication no\nMaxAuthTries 3\n"

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def run_sentinel(self, sshd_config, *args):
        return subprocess.run(
            ["bash", str(ROOT / "sentinel.sh"), *args],
            env=fake_host(self.folder, sshd_config), capture_output=True, text=True,
        )

    def test_clean_host_and_quiet_log_exit_0(self):
        quiet_log = self.folder / "auth.log"
        quiet_log.write_text(
            "Dec  9 10:00:00 lab sshd[1]: Accepted publickey for alice "
            "from 192.0.2.5 port 22 ssh2\n",
            encoding="utf-8",
        )
        result = self.run_sentinel(self.SAFE_SSH, "--log", str(quiet_log))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Findings (most severe first):\n  none", result.stdout)

    def test_log_alerts_and_audit_warnings_share_one_report(self):
        markdown = self.folder / "report.md"
        result = self.run_sentinel(
            "PasswordAuthentication yes\n",
            "--log", str(FIXTURES / "sample_correlation.log"),
            "--output", str(markdown), "--", "--year", "2000",
        )
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("[HIGH]    T1078", result.stdout)
        self.assertIn("[WARNING] SSH-02", result.stdout)
        self.assertIn("| WARNING | SSH-02 |", markdown.read_text(encoding="utf-8"))

    def test_allowed_network_is_left_out_and_counted(self):
        result = self.run_sentinel(
            self.SAFE_SSH, "--log", str(FIXTURES / "openssh10_spraying.log"),
            "--", "--allow", "127.0.0.0/8",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 failed logins, 0 accepted logins, 18 events from --allow networks",
                      result.stdout)

    def test_baseline_is_saved_then_compared(self):
        baseline = self.folder / "baseline.json"
        options = ("--log", str(FIXTURES / "sample_auth.log"), "--baseline", str(baseline))
        first = self.run_sentinel(self.SAFE_SSH, *options)
        self.assertIn(f"Baseline saved to: {baseline}", first.stdout)
        self.assertNotIn("Changes since baseline", first.stdout)

        second = self.run_sentinel("PasswordAuthentication yes\n", *options)
        self.assertIn("Changes since baseline (", second.stdout)
        self.assertIn("  New WARNING SSH-02: PasswordAuthentication is yes", second.stdout)
        self.assertNotIn("Baseline saved", second.stdout)

    def test_broken_baseline_exits_2(self):
        baseline = self.folder / "baseline.json"
        baseline.write_text("not json", encoding="utf-8")
        result = self.run_sentinel(self.SAFE_SSH, "--log", str(FIXTURES / "sample_auth.log"),
                                   "--baseline", str(baseline))
        self.assertEqual(result.stdout, "")
        self.assertEqual(result.returncode, 2)
        self.assertIn("Error reading baseline", result.stderr)

    def test_analyzer_help_is_refused(self):
        result = self.run_sentinel(self.SAFE_SSH, "--log", str(FIXTURES / "sample_auth.log"),
                                   "--", "--help")
        self.assertEqual(result.returncode, 2)
        self.assertIn("python3 analyzer/analyzer.py --help", result.stderr)
        self.assertNotIn("ssh.json", result.stderr)

    def test_tool_errors_exit_2(self):
        result = self.run_sentinel(self.SAFE_SSH, "--log", str(self.folder / "missing.log"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("No such file or directory", result.stderr)
        self.assertEqual(result.stdout, "")


class CombinedReportInputTest(unittest.TestCase):
    """Wrong input files must give exit code 2 and name the file, never a traceback."""

    AUDIT = {
        "generated": "2026-12-10 10:00:00",
        "host": "lab",
        "summary": {"pass": 1, "warning": 0, "info": 0, "hardening_index": 100},
        "results": [],
    }

    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.audit = self.write("audit.json", json.dumps(self.AUDIT))
        self.ssh = self.folder / "ssh.json"
        subprocess.run(
            [sys.executable, str(ROOT / "analyzer" / "analyzer.py"),
             str(FIXTURES / "sample_auth.log"), "--year", "2026", "--output", str(self.ssh)],
            capture_output=True, check=False,
        )

    def write(self, name, text):
        path = self.folder / name
        path.write_text(text, encoding="utf-8")
        return path

    def combine(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "analyzer" / "combined_report.py"), *map(str, args)],
            capture_output=True, text=True,
        )

    def test_valid_files_work(self):
        result = self.combine(self.audit, self.ssh)
        self.assertEqual(result.returncode, 1, result.stderr)
        self.assertIn("SENTINEL report  host=lab", result.stdout)

    def test_json_without_audit_fields_exits_2(self):
        empty = self.write("empty.json", "{}")
        result = self.combine(empty, self.ssh)
        self.assertEqual(result.returncode, 2)
        self.assertIn(f"{empty} is not a valid host audit", result.stderr)
        self.assertIn("auditor.sh --json", result.stderr)
        self.assertNotIn("Traceback", result.stderr)

    def test_ssh_report_as_baseline_exits_2(self):
        result = self.combine(self.audit, self.ssh, "--baseline", self.ssh)
        self.assertEqual(result.returncode, 2)
        self.assertIn(f"{self.ssh} is not a valid baseline", result.stderr)
        self.assertEqual(result.stdout, "")

    def test_audit_as_ssh_report_exits_2(self):
        result = self.combine(self.audit, self.audit)
        self.assertEqual(result.returncode, 2)
        self.assertIn(f"{self.audit} is not a valid SSH log report", result.stderr)

    def test_bad_json_names_the_file(self):
        broken = self.write("broken.json", "not json")
        result = self.combine(broken, self.ssh)
        self.assertEqual(result.returncode, 2)
        self.assertIn(f"Error reading host audit {broken}:", result.stderr)


if __name__ == "__main__":
    unittest.main()
