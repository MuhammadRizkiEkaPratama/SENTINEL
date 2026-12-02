# SENTINEL

SENTINEL is a two-tool security toolkit for Phase 1 of the IqraSec Academy Scripting & Automation internship. It pairs local Linux security checks with offline analysis of SSH authentication logs.

| Tool | Purpose |
| --- | --- |
| [Linux Security Auditor](Phase-1/Bash-Tool/README.md) | Review Linux system, account, firewall, SSH, and file-permission settings using Bash. |
| [SOC Log Analyzer](Phase-1/Python-Tool/README.md) | Analyze OpenSSH authentication logs and report repeated failures and login correlations using Python. |

## Quick Start

From the repository root:

```bash
bash Phase-1/Bash-Tool/tool.sh --help
python3 Phase-1/Python-Tool/tool.py Phase-1/Python-Tool/sample_correlation.log
```

## Repository Structure

```text
Phase-1/
  Bash-Tool/
    tool.sh
    README.md
  Python-Tool/
    tool.py
    README.md
    sample_auth.log
    sample_correlation.log
```

## Scope and Limitations

The Bash auditor reads local settings. Account privileges, installed tools, and the host environment affect what it can inspect. The Python analyzer reads a static log file. It assumes yearless syslog timestamps are from a single calendar year. Treat findings as starting points for manual review.

Future work includes testing more Linux configurations and supporting year-aware OpenSSH logs.
