"""Turn SSH log lines into usable fields."""

import re
from datetime import datetime


# OpenSSH adds "invalid user" before the username for unknown accounts.
FAILED_LOGIN_PATTERN = re.compile(
    r"sshd\[\d+\]: Failed password for (?:invalid user )?"
    r"(?P<username>\S+) from (?P<ip>\S+) port \d+\b"
)
# Match both authentication methods while ignoring optional key details after the port.
ACCEPTED_LOGIN_PATTERN = re.compile(
    r"sshd\[\d+\]: Accepted (?P<method>password|publickey) for "
    r"(?P<username>\S+) from (?P<ip>\S+) port \d+\b"
)


# OpenSSH can log this separately from a later "Failed password" entry.
INVALID_USER_PATTERN = re.compile(
    r"sshd\[\d+\]: Invalid user (?P<username>\S+) from (?P<ip>\S+) port \d+\b"
)


def parse_failed_login(line):
    """Return the username and source IP for a failed SSH password login."""
    match = FAILED_LOGIN_PATTERN.search(line)
    if match is None:
        return None

    return match.group("username"), match.group("ip")


def parse_accepted_login(line):
    """Return the username, source IP, and method for a successful SSH login."""
    match = ACCEPTED_LOGIN_PATTERN.search(line)
    if match is None:
        return None

    return match.group("username"), match.group("ip"), match.group("method")


def parse_syslog_timestamp(line):
    """Parse a traditional syslog timestamp within a single calendar year."""
    fields = line.split(maxsplit=3)
    try:
        # Syslog omits the year. Use a leap year so February 29 is valid.
        return datetime.strptime("2000 " + " ".join(fields[:3]), "%Y %b %d %H:%M:%S")
    except ValueError:
        return None
