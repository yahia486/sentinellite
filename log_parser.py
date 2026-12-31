"""Turn authentication log lines into events."""
import ipaddress
import re
from datetime import datetime, timezone
from typing import NamedTuple

# 2026-10-31 14:01:00 FAILED 192.168.1.50 [username]
SIMPLE = re.compile(r"(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (SUCCESS|FAILED) (\S+)(?: (\S+))?")

# sshd lines with ISO 8601 timestamps. An attacker chooses the username and can put
# " from 1.2.3.4" inside it, so the address is matched at the end of the line.
SSHD = re.compile(r"(\S+) \S+ sshd(?:-session)?\[\d+\]: (Accepted|Failed) \S+ for "
                  r"(?:invalid user )?(.*) from (\S+) port \d+(?: ssh2.*)?")


class Event(NamedTuple):
    time: datetime
    success: bool
    ip: str
    user: str


def parse_line(line):
    """Return an Event, or None if the line is not a login attempt."""
    line = line.strip()
    try:
        if match := SIMPLE.fullmatch(line):
            time, result, ip, user = match.groups()
            time = datetime.strptime(time, "%Y-%m-%d %H:%M:%S")
        elif match := SSHD.fullmatch(line):
            time, result, user, ip = match.groups()
            time = datetime.fromisoformat(time)
            if time.tzinfo:
                time = time.astimezone(timezone.utc).replace(tzinfo=None)
        else:
            return None
        ip = str(ipaddress.ip_address(ip))
    except (ValueError, OverflowError):
        return None
    return Event(time, result in ("SUCCESS", "Accepted"), ip, (user or "")[:64])


def read_log(path):
    """Return (events, number of skipped lines)."""
    events, skipped = [], 0
    with open(path, encoding="utf-8", errors="replace") as file:
        for line in file:
            if event := parse_line(line):
                events.append(event)
            elif line.strip():
                skipped += 1
    return events, skipped
