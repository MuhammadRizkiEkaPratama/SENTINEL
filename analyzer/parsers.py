"""Turn OpenSSH log lines into events that all have the same fields."""

import re
from datetime import datetime, timedelta

SYSLOG_FORMAT = "%Y %b %d %H:%M:%S"

# Since OpenSSH 9.8 each connection is handled, and logged, by "sshd-session".
# rsyslog folds identical lines into "message repeated N times: [ ... ]".
SSHD_PREFIX = r"sshd(?:-session)?\[\d+\]: (?:message repeated (?P<repeat>\d+) times: \[ )?"

EVENT_PATTERNS = [
    ("failed", re.compile(
        SSHD_PREFIX + r"Failed (?P<method>\S+) for (?:invalid user )?"
        r"(?P<user>\S+) from (?P<ip>\S+) port \d+\b"
    )),
    ("accepted", re.compile(
        SSHD_PREFIX + r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port \d+\b"
    )),
    ("invalid_user", re.compile(
        SSHD_PREFIX + r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port \d+\b"
    )),
    ("preauth_disconnect", re.compile(
        SSHD_PREFIX + r"Connection closed by (?:authenticating|invalid) user (?P<user>\S+) "
        r"(?P<ip>\S+) port \d+ \[preauth\]"
    )),
]


def parse_syslog_time(text, year, now):
    """Parse "Dec  9 10:01:22", which has no year."""
    if year is not None:
        return datetime.strptime(f"{year} {text}", SYSLOG_FORMAT)
    # Assume the current year, or last year when that date has not happened yet.
    # The one-day margin covers clocks and time zones that differ slightly.
    for candidate in (now.year, now.year - 1):
        try:
            parsed = datetime.strptime(f"{candidate} {text}", SYSLOG_FORMAT)
        except ValueError:
            continue
        if parsed <= now + timedelta(days=1):
            return parsed
    return None


def parse_timestamp(line, year=None, now=None):
    """Read an ISO-8601 or traditional syslog timestamp from the start of a line."""
    fields = line.split(maxsplit=3)
    try:
        # Keep the wall-clock time so ISO and syslog times can be compared.
        return datetime.fromisoformat(fields[0]).replace(tzinfo=None)
    except (IndexError, ValueError):
        pass
    try:
        return parse_syslog_time(" ".join(fields[:3]), year, now or datetime.now())
    except ValueError:
        return None


def parse_line(line, year=None):
    """Return an event for a supported sshd line, or None."""
    for event_type, pattern in EVENT_PATTERNS:
        match = pattern.search(line)
        if match:
            return {
                "type": event_type,
                "time": parse_timestamp(line, year),
                "user": match["user"],
                "ip": match["ip"],
                "method": match.groupdict().get("method"),
                "count": int(match["repeat"] or 1),
            }
    return None
