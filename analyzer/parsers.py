"""Turn OpenSSH log lines into events that all have the same fields."""

import re
from datetime import datetime

# Syslog omits the year. Use a leap year so February 29 is valid.
SYSLOG_YEAR = 2000

# rsyslog folds identical lines into "message repeated N times: [ ... ]".
SSHD_PREFIX = r"sshd\[\d+\]: (?:message repeated (?P<repeat>\d+) times: \[ )?"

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
        SSHD_PREFIX + r"Connection closed by authenticating user (?P<user>\S+) "
        r"(?P<ip>\S+) port \d+ \[preauth\]"
    )),
]


def parse_timestamp(line):
    """Read an ISO-8601 or traditional syslog timestamp from the start of a line."""
    fields = line.split(maxsplit=3)
    try:
        # Keep the wall-clock time so ISO and syslog times can be compared.
        return datetime.fromisoformat(fields[0]).replace(tzinfo=None)
    except (IndexError, ValueError):
        pass
    try:
        return datetime.strptime(f"{SYSLOG_YEAR} {' '.join(fields[:3])}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_line(line):
    """Return an event for a supported sshd line, or None."""
    for event_type, pattern in EVENT_PATTERNS:
        match = pattern.search(line)
        if match:
            return {
                "type": event_type,
                "time": parse_timestamp(line),
                "user": match["user"],
                "ip": match["ip"],
                "method": match.groupdict().get("method"),
                "count": int(match["repeat"] or 1),
            }
    return None
