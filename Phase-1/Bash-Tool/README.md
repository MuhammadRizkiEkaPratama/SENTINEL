# Linux Security Auditor

> Phase 1 documentation, kept for reference. `tool.sh` is not on this branch; it is at
> the git tag [`phase-1`](https://github.com/MuhammadRizkiEkaPratama/SENTINEL/tree/phase-1).
> The current version is `auditor/auditor.sh`. See the [main README](../../README.md).

## Tool Name

SENTINEL Linux Security Auditor (`tool.sh`)

## Objective

Run a read-only review of basic Linux security settings and flag findings for manual review.

## Features

- Reports the operating system, hostname, kernel, and uptime.
- Reviews accounts with UID 0, regular accounts, empty password fields, sudo group membership, and readable sudoers settings.
- Checks UFW status when available and reports whether nftables or iptables commands are available.
- Reads the main SSH server configuration for `PermitRootLogin` when possible.
- Lists world-writable files and directories in `/etc` and `/home`, with a summary of PASS, WARNING, and INFO results.

## Requirements

Use Bash and standard Linux utilities. UFW and an OpenSSH server configuration are optional. Run as a regular user for the basic checks. WSL 2 has limited visibility into the Windows host firewall. Unreadable paths and files can limit the audit.

## How to Run

From `Phase-1/Bash-Tool`, run:

```bash
bash tool.sh --help
bash tool.sh
```

Exit codes are `0` for a run with no warnings, `1` for a run with at least one warning, and `2` for invalid arguments or a report write error.

## Example Usage

```bash
bash tool.sh --output /tmp/sentinel-linux-audit.txt
```

The report includes a timestamp. Use a report path you are comfortable overwriting.

## Example Output

This summary was observed during a normal run on the WSL test system.

```text
=== Security Summary ===
PASS:          6
WARNING:       0
INFO:          10
Total results: 16
```

The total counts reported results. The values depend on the system and the account used to run the audit.

## Challenges Faced

- In WSL, an unavailable firewall command provides no evidence about whether a firewall is active. The tool reports unavailable commands as INFO.
- Some checks need privileges to read their input. The tool reports restricted access and continues the audit.
- Saving the report and returning an exit code both depend on keeping the result counters in the main shell.

## Future Improvements

- Check SSH settings from included configuration files.
- Add fixture-based tests for readable SSH configurations and installed firewall tools.
- Document which directories could not be read during the permission scan.
