# SENTINEL

[![tests](https://github.com/MuhammadRizkiEkaPratama/SENTINEL/actions/workflows/tests.yml/badge.svg?branch=main)](https://github.com/MuhammadRizkiEkaPratama/SENTINEL/actions/workflows/tests.yml)

SENTINEL checks one Linux host for weak security settings and reads its SSH logs for
password attacks. One command runs both checks and prints one report. It is a small,
host-based intrusion detection tool written for the IqraSec Academy Scripting & Automation
internship (Phase 2).

It answers three questions:

1. Are any security settings on this host weak?
2. Is someone guessing SSH passwords?
3. Did someone log in after many failed attempts?

It uses only Bash and the Python standard library. There is nothing to install.

## Quick start

```bash
git clone https://github.com/MuhammadRizkiEkaPratama/SENTINEL.git
cd SENTINEL
sudo ./sentinel.sh
```

Run it with `sudo` for a full check. `/etc/sudoers` can only be read by root, and
`/var/log/auth.log` by root or the `adm` group. Without `sudo`, the host audit marks what it
could not read as `INFO`. If the SSH log cannot be read, SENTINEL stops with exit code 2.

To try it without root, point it at the recorded attack in the test fixtures:

```bash
./sentinel.sh --log tests/fixtures/openssh10_spraying.log
```

## Example output

A real run of `sudo ./sentinel.sh` on Ubuntu 26.04 (OpenSSH 10.2) after six wrong passwords
for six different usernames. The host name is changed to `lab`. The two KRN-01 warnings are
the Linux kernel defaults.

```text
SENTINEL report  host=lab  2026-12-10 01:58:05

Host audit  PASS 9, WARNING 5, INFO 11, index 64/100
SSH log     359 lines read, 6 failed logins, 0 accepted logins

Findings (most severe first):
  [HIGH]    T1110.003  127.0.0.1: 6 failed logins, 6 usernames in one window (many usernames tried)
  [WARNING] PWD-01     PASS_MAX_DAYS is 99999; 365 or fewer is recommended
  [WARNING] SSH-02     PasswordAuthentication is not set (default yes) (passwords can be guessed)
  [WARNING] SSH-04     MaxAuthTries is not set (default 6); 4 or fewer is recommended
  [WARNING] KRN-01     net.ipv4.conf.all.accept_redirects is 1; 0 is recommended
  [WARNING] KRN-01     net.ipv4.conf.all.send_redirects is 1; 0 is recommended

Exit code 1: review the findings.
```

## How it works

```mermaid
flowchart LR
    S["sentinel.sh"] --> A["auditor/auditor.sh<br/>host settings"]
    S --> B["analyzer/analyzer.py<br/>SSH logs"]
    A -->|audit JSON| C["analyzer/combined_report.py"]
    B -->|SSH JSON| C
    C --> T["Terminal report"]
    C --> M["Markdown file, with -o"]
```

`sentinel.sh` runs the two tools, saves their JSON output in a temporary folder, and passes
both files to `combined_report.py`. With `--baseline`, `analyzer/baseline.py` compares the
host audit with a saved one. Each tool also works on its own. The combined report is a
separate script, not an option of `analyzer.py`, so the analyzer stays a plain SSH log tool.

Inside the analyzer, each log line goes through three steps:

| File | Step |
| --- | --- |
| `analyzer/parsers.py` | Turns one log line into an event: time, type, user, IP, method |
| `analyzer/detections.py` | Finds attack patterns in the events |
| `analyzer/reports.py` | Prints the text report and writes the JSON report |

## What it detects

[docs/detections.md](docs/detections.md) shows how each finding is decided, with diagrams,
defaults, and the cases where a rule can be wrong.

### SSH log rules

All counts are per source IP inside one sliding time window (default 5 minutes).

| Finding | MITRE ATT&CK | Triggered when |
| --- | --- | --- |
| `[HIGH]` password spraying | [T1110.003](https://attack.mitre.org/techniques/T1110/003/) | One IP tries 5 or more different usernames |
| `[HIGH]` password guessing | [T1110.001](https://attack.mitre.org/techniques/T1110/001/) | One IP fails 5 or more times |
| `[HIGH]` login after failures | [T1078](https://attack.mitre.org/techniques/T1078/) | A login succeeds after 5 or more failures from the same IP |
| `[MEDIUM]` repeated failures | none | 2 to 4 failures, below the threshold |
| `[INFO]` isolated failure | none | 1 failure, often a typo |

Spraying is checked before guessing. Six usernames tried once each are also six failures,
and they should be reported as spraying.

The analyzer reads these OpenSSH lines: `Failed <method>` (such as `Failed password` and
`Failed publickey`), `Accepted`,
`Invalid user`, `Connection closed by authenticating/invalid user ... [preauth]`, and
`message repeated N times`. It accepts both the classic syslog timestamp (`Dec  9 10:01:22`)
and ISO 8601 (`2026-12-09T10:01:22.123456+07:00`), and both `sshd[...]` and the
`sshd-session[...]` process name used since OpenSSH 9.8.

### Host checks

| ID | Check | WARNING when |
| --- | --- | --- |
| SYS-01..04 | OS, host name, kernel, uptime | never (information only) |
| USR-01 | Accounts with UID 0 | an account other than root has UID 0 |
| USR-02 | Regular user accounts | never (information only) |
| USR-03 | Empty password fields in `/etc/passwd` | any account has one |
| USR-04 | Members of the sudo group | never (information only) |
| USR-05 | `NOPASSWD` in `/etc/sudoers` and `/etc/sudoers.d` | a rule allows sudo without a password |
| PWD-01 | `PASS_MAX_DAYS` in `/etc/login.defs` | it is not set or above 365 days |
| PWD-02 | Permissions of `/etc/shadow` | the group can write it or other users have any access |
| FW-01 | UFW status | UFW is installed but not active |
| FW-02 | Other firewall tools (nft, iptables) | never (information only) |
| NET-01 | Ports open to the network (`ss -tulpn`) | never (a list to review) |
| SSH-01 | `PermitRootLogin` | it is `yes` |
| SSH-02 | `PasswordAuthentication` | it is not `no` |
| SSH-03 | `PermitEmptyPasswords` | it is `yes` |
| SSH-04 | `MaxAuthTries` | it is not set or above 4 |
| KRN-01 | Kernel network and memory settings (see below) | a value differs from the table |
| PERM-01 | World-writable files and folders in `/etc` and `/home` | any are found |
| PERM-02 | SUID and SGID files on the root filesystem | the program is on the GTFOBins list |

Ubuntu's `sshd_config` includes `/etc/ssh/sshd_config.d/*.conf` before any setting, and sshd
keeps the first value it reads. So the auditor reads those files first, then
`/etc/ssh/sshd_config`. Lines inside a `Match` block are skipped, because they apply only to
some users or addresses.

NET-01 leaves out ports on loopback addresses (`127.0.0.0/8`, `::1`), which only this host can
reach. It is never a warning, because only the owner knows which services should be public.

KRN-01 reads the running values from `/proc/sys`. The recommended values follow the CIS
benchmarks for a host that is not a router:

| Setting | Recommended | Why |
| --- | --- | --- |
| `net.ipv4.ip_forward` | 0 | The host does not pass traffic between networks |
| `net.ipv4.conf.all.accept_redirects` | 0 | ICMP redirects cannot change the routing table |
| `net.ipv4.conf.all.send_redirects` | 0 | The host does not tell others how to route |
| `net.ipv4.conf.all.accept_source_route` | 0 | A sender cannot choose the route of its packets |
| `net.ipv4.tcp_syncookies` | 1 | The host keeps working during a SYN flood |
| `kernel.randomize_va_space` | 2 | Memory addresses are random (ASLR), which makes exploits harder |

A host that runs Docker or works as a router needs `ip_forward` set to 1. That warning is
expected there.

PERM-02 lists every file with the SUID or SGID bit. Such a program runs with the rights of
its owner or group, often root, whoever starts it. Programs such as `passwd` and `sudo` need
this. A warning is given only when the program is one that
[GTFOBins](https://gtfobins.org/) lists as able to start a shell or read and write any file
with SUID, for example `find`, `vim`, `python3`, or `bash`. Any user could use
it to become root.

### Hardening index

The host audit ends with one number from 0 to 100:

```text
hardening index = PASS / (PASS + WARNING) x 100, rounded
```

INFO results are left out, because they mean "not checked" or "for information". Every check
counts the same. With 9 PASS and 5 WARNING results the index is 64. The number is a summary
for comparing runs on the same host, before and after a change. It does not change the exit
code, and it is not comparable with the Lynis hardening index, which weighs its tests
differently. Compare runs made the same way, both with `sudo` or both without, because a
check that cannot be read becomes INFO and leaves the count.

## Usage

### sentinel.sh

```text
./sentinel.sh [OPTIONS] [-- ANALYZER_OPTIONS]

  -l, --log FILE      SSH log to read; repeat for more files, - reads standard input
                      (default: every /var/log/auth.log* file)
  -o, --output FILE   Also save the report as Markdown
  -b, --baseline FILE Compare the host audit with FILE and list what changed;
                      if FILE does not exist, save this audit there
  --                  Pass the rest to analyzer.py
```

Examples:

```bash
sudo ./sentinel.sh -o report.md                    # also save a Markdown report
sudo ./sentinel.sh -b /root/sentinel-baseline.json # compare with the first run
sudo ./sentinel.sh -- --since 2026-12-01           # only events from 1 December
sudo ./sentinel.sh -- --allow 192.168.1.0/24       # ignore logins from the home network
sudo ./sentinel.sh -- --blocklist block.sh         # write ufw commands for HIGH IPs
journalctl -u ssh | sudo ./sentinel.sh --log -     # hosts that keep logs only in journald
```

With `--baseline`, the first run saves the host audit as JSON. Later runs add a section that
lists only what changed since then: the hardening index, new and fixed warnings, and new or
removed items in a list, such as a new SUID file or a new open port. A real run, after
`python3 -m http.server 8080` was started between the two runs:

```text
Changes since baseline (2026-12-10 02:04:15):
  New in NET-01: tcp 0.0.0.0:8080 python3
```

The changes do not change the exit code. To start a new baseline, delete the file.

### analyzer/analyzer.py

```text
python3 analyzer/analyzer.py [OPTIONS] LOG_FILE [LOG_FILE ...]

  --threshold N     Failed logins per IP within the window (default: 5)
  --spray-users N   Usernames per IP within the window that count as spraying (default: 5)
  --window MIN      Time window in minutes (default: 5)
  --year YEAR       Year for syslog timestamps, which do not record one
  --since TIME      Only read events from this time
  --until TIME      Only read events up to this time or date
  --allow NETWORK   Trusted IP address or CIDR network to leave out; repeat for more
  --top N           IPs and usernames to list by failed logins (default: 10)
  -v, --verbose     Also print every login event and every isolated failure
  -o, --output FILE Save the analysis to a JSON file
  --csv FILE        Save the rating of each IP to a CSV file
  --blocklist FILE  Save ufw commands that block the HIGH IPs; nothing is blocked
```

The CSV file has one row per IP, most severe first, and opens in any spreadsheet program:

```text
ip,severity,mitre,peak_failures,peak_usernames,reason
127.0.0.1,HIGH,T1110.003,6,6,many usernames tried
```

`--blocklist` is a dry run: it writes a shell script for you to review and nothing is
blocked until you run it yourself with `sudo sh FILE`. Each HIGH IP gets one line. For
`tests/fixtures/sample_auth.log`:

```text
#!/bin/sh
# SENTINEL blocklist (dry run). Nothing has been blocked.
# Review every line, then run: sudo sh THIS_FILE
ufw prepend deny from 192.0.2.40 comment 'SENTINEL T1110.001'
```

`prepend` puts the rule above every `allow` rule, such as the one that opens SSH. A plain
`ufw deny` would be added below that rule, so SSH traffic from the IP would still be allowed.
Loopback addresses are left out, because blocking them cuts off the host itself. When sshd
logs a host name instead of an address (`UseDNS yes`), it is written as a comment only: the
attacker controls that name, so it never goes into a command.

Log files ending in `.gz` are decompressed, and `-` reads standard input. Several files are
read as one log, so rotated logs can be passed together:
`sudo python3 analyzer/analyzer.py /var/log/auth.log*`

### auditor/auditor.sh

```text
bash auditor/auditor.sh [OPTIONS]

  -o, --output FILE   Save the report to FILE instead of the screen
      --json          Print the report as JSON
```

### Exit codes

All three commands use exit codes 0, 1, and 2, so they can be used in scripts and cron jobs.
The analyzer returns 1 for HIGH findings, the auditor for WARNING results.

| Code | Meaning |
| --- | --- |
| 0 | No HIGH or WARNING finding |
| 1 | At least one HIGH or WARNING finding |
| 2 | Invalid option or error, for example a log file that cannot be read |

A log with no SSH events, such as a newly rotated `auth.log`, is not an error: the report
shows 0 failed and 0 accepted logins, and the analyzer exits with code 0.

## Running the tests

```bash
python3 -m unittest discover tests -v
bash tests/test_auditor.sh
shellcheck sentinel.sh auditor/auditor.sh tests/test_auditor.sh
```

The Python tests cover the parser, the detections, the command-line options, and a full
`sentinel.sh` run. GitHub Actions runs all of them on Python 3.11 and 3.14 after every push.
The Bash tests run the auditor against fake
`passwd`, `sudoers`, `sshd_config`, `login.defs`, and `/proc/sys` files and a fake `ss`
command, so they do not depend on the host.
`tests/fixtures/` holds small logs with known answers. `openssh10_spraying.log` is a real
recording from an OpenSSH 10.2 server: the first real-world test found that the analyzer
did not read the `sshd-session` lines, and this fixture keeps that bug from coming back.

### Large logs

`tests/make_log.py` writes a synthetic log of any size: normal key logins, cron lines, about
1% single mistyped passwords, and three planted attacks from documentation addresses
(password guessing, password spraying, and a login after six failures). The same seed always
gives the same log, and a test checks that the analyzer finds exactly the planted attacks.

```bash
python3 tests/make_log.py --lines 100000 > /tmp/big.log
/usr/bin/time -f "%e s %M KB" python3 analyzer/analyzer.py /tmp/big.log --year 2026
```

On the test machine (WSL2, Python 3.14), three runs each: 100,000 lines take about 1.8
seconds and 31 MB of memory, one million lines about 17 seconds and 150 MB. Writing the log
is not included.

Tested on Ubuntu 26.04 (WSL2) with Python 3.14, Bash 5.3, and OpenSSH 10.2.

## Screenshots

Taken on the test machine on 2026-12-10, with the host name set to `lab`.

`sudo ./sentinel.sh`: one report for the host audit and the SSH log.

![SENTINEL report](docs/screenshots/01-sentinel-report.png)

The Python tests, the Bash tests, and shellcheck.

![Tests passing](docs/screenshots/02-tests.png)

GitHub Actions runs the tests after every push.

![GitHub Actions runs](docs/screenshots/03-ci.png)

`--baseline`: the first run saves the audit, the second run lists what changed after a web
server was started on port 8080.

![Baseline comparison](docs/screenshots/04-baseline.png)

A synthetic log of 100,000 lines: the three planted attacks are found in under 2 seconds.

![Large log](docs/screenshots/05-large-log.png)

## Requirements

- Linux with Bash 4 or newer
- Python 3.11 or newer
- `sudo` for a full audit (optional)

## Limitations

- It checks one host, once. It does not watch logs in real time and has no central server
  or dashboard.
- It reports signs of attacks but does not block IP addresses. `--blocklist` only writes the
  commands. The blocklist uses ufw. Hosts that use nftables or iptables without ufw need
  their own rules.
- It reads OpenSSH logs only. Other services (web servers, FTP) are not covered.
- Syslog timestamps have no year. The analyzer guesses it from today's date, or uses
  `--year`. ISO 8601 timestamps do not need a guess.
- Many users behind one shared IP (NAT, VPN) can look like an attack. One admin who mistypes
  a password five times will also trigger password guessing. Use `--allow` for networks you
  trust. Events from them are counted but not rated, so an attacker inside a trusted network
  is not reported.
- The firewall check only looks at UFW status. It does not review firewall rules.
- Anyone who can write the baseline file can hide a change. Keep it where only root can
  write, such as `/root`. Compare runs made the same way (both with `sudo` or both without).
- SSH settings inside `Match` blocks are not checked.
- `PASS_MAX_DAYS` only applies to accounts created after it is set. Existing accounts keep
  their own value (see `chage -l USER`).
- Without `sudo`, NET-01 cannot show the program name for ports opened by other users.
- PERM-02 matches program names, not file contents. A shell copied under another name is
  listed but not flagged.

## Future improvements

These were planned but left out to keep the tool small:

- A rules file (`rules.toml`) for thresholds, kernel settings, and the GTFOBins list, so
  they can change without editing the code. Python 3.11 reads TOML with `tomllib`, so this
  needs no new package.
- Read only the log lines added since the last run, as fail2ban does, and a follow mode that
  watches the log as it grows.
- More host checks: cron jobs and folders in `PATH` that other users can write.
- Read auditd logs, not only SSH logs.
- Write the detection rules in Sigma format, so other tools can use them.
- Blocklist commands for nftables and iptables, not only ufw.

## Project history

Phase 1 had two separate tools: a Bash auditor (`tool.sh`) and a Python SSH log analyzer
(`tool.py`). Phase 2 joins them into one report and adds password spraying detection,
MITRE ATT&CK labels, ISO 8601 and OpenSSH 10 log formats, `.gz` and standard input,
time filters, JSON output for the auditor, and automated tests.

The Phase 1 code is kept at the git tag
[`phase-1`](https://github.com/MuhammadRizkiEkaPratama/SENTINEL/tree/phase-1).
The `Phase-1/` folder keeps its documentation and screenshots. [CHANGELOG.md](CHANGELOG.md)
lists every change with its commit.

## License

[MIT](LICENSE)
