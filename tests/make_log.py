"""Write a synthetic SSH auth log with three known attacks, for tests and speed checks.

Example: python3 tests/make_log.py --lines 100000 > /tmp/big.log
"""

import argparse
import random
import sys
from datetime import datetime, timedelta

START = datetime(2026, 12, 1)
# Written out so the output does not depend on the system language (locale).
MONTHS = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
USERS = ("alice", "bob", "carol", "deploy", "backup")
SPRAYED_USERS = ("admin", "test", "oracle", "ubuntu", "git", "postgres", "guest", "user")
# One in TYPO_RATE normal lines is a single mistyped password, which must not raise an alert.
TYPO_RATE = 100
# One in CRON_RATE normal lines comes from another program and must be ignored.
CRON_RATE = 5


def failed(user, ip_address, port):
    return f"sshd[1001]: Failed password for {user} from {ip_address} port {port} ssh2"


def planted_attacks():
    """Each attack is a list of lines, one second apart, from a documentation address."""
    guessing = [failed("root", "203.0.113.10", 40000 + n) for n in range(20)]
    spraying = [failed(f"invalid user {user}", "203.0.113.20", 41000 + n)
                for n, user in enumerate(SPRAYED_USERS)]
    break_in = [failed("deploy", "203.0.113.30", 42000 + n) for n in range(6)]
    break_in.append("sshd[1001]: Accepted password for deploy from 203.0.113.30 port 42006 ssh2")
    return [guessing, spraying, break_in]


def normal_line(rng):
    roll = rng.randrange(TYPO_RATE)
    user = rng.choice(USERS)
    ip_address = f"198.51.100.{rng.randint(1, 254)}"
    port = rng.randint(30000, 60000)
    if roll == 0:
        return failed(user, ip_address, port)
    if roll % CRON_RATE == 0:
        return "CRON[2002]: pam_unix(cron:session): session opened for user root(uid=0)"
    return f"sshd[1001]: Accepted publickey for {user} from {ip_address} port {port} ssh2"


def build_lines(total, rng):
    attacks = planted_attacks()
    normal_count = total - sum(len(attack) for attack in attacks)
    lines = [normal_line(rng) for _ in range(normal_count)]
    # Insert from the end so earlier positions stay correct: at 3/4, 2/4, and 1/4 of the log.
    for position in range(len(attacks), 0, -1):
        index = normal_count * position // (len(attacks) + 1)
        lines[index:index] = attacks[position - 1]
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--lines", type=int, default=100_000, help="Lines to write")
    parser.add_argument("--seed", type=int, default=1, help="Same seed, same log")
    args = parser.parse_args()
    minimum = sum(len(attack) for attack in planted_attacks())
    if args.lines < minimum:
        parser.error(f"--lines must be at least {minimum}, the number of attack lines")

    for second, line in enumerate(build_lines(args.lines, random.Random(args.seed))):
        time = START + timedelta(seconds=second)
        sys.stdout.write(f"{MONTHS[time.month - 1]} {time.day:2d} {time:%H:%M:%S} lab {line}\n")


if __name__ == "__main__":
    main()
