# SOC Log Analyzer

> Phase 1 documentation, kept for reference. `tool.py` is not on this branch; it is at
> the git tag [`phase-1`](https://github.com/MuhammadRizkiEkaPratama/SENTINEL/tree/phase-1).
> The current version is `analyzer/analyzer.py`. See the [main README](../../README.md).

## Tool Name

SENTINEL SOC Log Analyzer (`tool.py`)

## Objective

Analyze a local OpenSSH authentication log and highlight patterns that may need manual review.

## Features

- Recognizes failed passwords, accepted passwords, accepted public keys, and standalone invalid-user entries in traditional OpenSSH syslog lines.
- Counts failed and accepted logins, and groups failures by source IP and username.
- Reports severity by IP, with a default threshold of five failures within five minutes.
- Flags a successful login after a qualifying series of failures from the same IP. Each series of failures contributes to at most one correlation alert.
- Exports the summary, severity results, and correlations as JSON.

## Requirements

Use Python 3.8 or newer and a readable UTF-8 log file. The tool uses the Python standard library. Time-window analysis assumes traditional syslog timestamps from a single calendar year. Include logs from systems or labs you are authorized to review.

## How to Run

From `Phase-1/Python-Tool`, run:

```bash
python3 tool.py --help
python3 tool.py sample_auth.log
```

The tool reports missing or empty input files and rejects thresholds below 1. It counts and skips unsupported log entries. Recognized logins with invalid timestamps still contribute to totals and are skipped in time-based checks.

## Example Usage

```bash
python3 tool.py sample_auth.log --threshold 6
python3 tool.py sample_correlation.log --output /tmp/sentinel-report.json
python3 -m json.tool /tmp/sentinel-report.json
```

Both bundled logs are synthetic. [Example JSON report](example-report.json) Use a report path you are comfortable overwriting. The tool rejects using the input log as the report destination.

## Example Output

This excerpt comes from the correlation sample.

```text
Failed logins: 5
Accepted logins: 4

=== Successful Logins After Repeated Failures (within 5 minutes) ===
  [HIGH] 192.0.2.40: successful login for demo at Dec 02 20:34:20 after 5 failed logins (review recommended)
```

The alert identifies a sequence worth reviewing. Time-window checks use source IP and timestamps. Correlation requires the failure timestamps to precede the success timestamp.

## Challenges Faced

- OpenSSH sometimes logs an invalid account and a later failed password attempt separately. The analyzer keeps standalone invalid-user entries separate from failed login totals.
- An IP may have many failures spread out over time. The analyzer finds the peak count within a five-minute window.
- Traditional syslog does not record a year. This version treats all entries as belonging to one calendar year.

## Future Improvements

- Support year-aware timestamps and logs spanning New Year.
- Add support for more OpenSSH log formats.
- Allow the time window to be configured from the command line.
