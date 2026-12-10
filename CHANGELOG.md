# Changelog

Each entry lists the commit that made the change.

## Phase 2 (December 2026)

Phase 2 joins the two Phase 1 tools into one host-based intrusion detection tool with one
report and one exit code.

### Structure

- `sentinel.sh` runs the host audit and the SSH log analysis and prints one report
  (`d29e243`).
- The Python analyzer is split into `parsers.py`, `detections.py`, and `reports.py`
  (`d089ba4`, `5599698`, `3c488a4`, `f4e53e5`). Regression tests written before the split
  check that the JSON report did not change (`024e9c2`).
- The Bash auditor moved to `auditor/auditor.sh` and is split into one function per group of
  checks (`cf168b1`, `3e8dbae`).
- The combined report is built by `analyzer/combined_report.py`, a separate script, so
  `analyzer.py` stays a plain SSH log tool (`d29e243`).
- MIT license, `.gitignore`, and LF line endings for every file (`9061023`, `6c01983`).

### SSH log analysis

- More OpenSSH formats: `Failed publickey`, `message repeated N times`, ISO 8601 timestamps
  (`44a5e9f`), and the `sshd-session` process name of OpenSSH 9.8 and newer (`d684ef7`).
- Password spraying detection, and MITRE ATT&CK labels on every HIGH rating: T1110.001,
  T1110.003, and T1078 (`6534bff`).
- `--window`, `--year`, `--since`, and `--until` (`ad55735`).
- Several log files, `.gz` files, and standard input (`a436413`).
- A short summary by default, with `--verbose` and `--top` for more (`6c6c99d`).
- Exit codes 0 (no HIGH or WARNING finding), 1 (HIGH or WARNING), and 2 (error)
  (`300aee0`).
- `--allow` leaves out trusted addresses and networks (`85f9805`).
- `--csv` saves the IP ratings as CSV (`1706029`).
- `--blocklist` writes `ufw` commands for HIGH IP addresses without running them
  (`1274d96`).

### Host audit

- SSH checks for `PasswordAuthentication`, `PermitEmptyPasswords`, and `MaxAuthTries`, read
  from `sshd_config.d/*.conf` first, as sshd does. The `NOPASSWD` check also reads
  `/etc/sudoers.d/` and skips comments. `--json` output (`3e8dbae`).
- Password policy (PWD-01, PWD-02), open ports (NET-01), and kernel settings (KRN-01)
  (`7ee97bb`).
- SUID and SGID programs, with a warning for programs on the GTFOBins list (PERM-02)
  (`e26db45`).
- Hardening index from 0 to 100 (`9894b61`).
- `--baseline` saves the first audit and lists what changed in later runs (`fda056d`).

### Fixes

- Input edge cases found in the Tier 1 review (`424ccf7`).
- Report printers are called directly, so shellcheck can check them (`73411f6`).
- Fixes from the final review (`7486c91`): a wrong input file for the combined report now
  gives exit code 2 and names the file; `./sentinel.sh -- --help` points to the analyzer
  help; an unreadable `/etc/passwd` stops the audit instead of giving a false PASS; a log
  that cannot be read suggests `sudo`.

### Tests and documentation

- Python unit tests from `024e9c2` on, and Bash tests for the auditor with fake system files
  from `3e8dbae` on. Each feature commit after them adds its own tests.
- Tests run on GitHub Actions with Python 3.11 and 3.14 (`c939456`).
- `tests/make_log.py` writes large logs with known attacks for speed tests (`694ba29`).
- README rewritten for Phase 2 (`3733535`) and `docs/detections.md` added (`0d49d7a`).
- Screenshots of a real run in `docs/screenshots/`, and a test status badge in the README.

## Phase 1 (2 December 2026)

Two separate tools, kept at the git tag
[`phase-1`](https://github.com/MuhammadRizkiEkaPratama/SENTINEL/tree/phase-1):

- `tool.sh`: a read-only Linux security audit with PASS, WARNING, and INFO results.
- `tool.py`: an SSH log analyzer with failure counts per IP, a 5-minute window, severity
  levels, login-after-failures correlation, and a JSON report.
