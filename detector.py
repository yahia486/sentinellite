"""Group login events into attacks."""
from collections import defaultdict
from datetime import datetime, timedelta
from typing import NamedTuple

THRESHOLD = 5
WINDOW = timedelta(minutes=5)
SPRAY_ACCOUNTS = 5

BRUTE_FORCE = "Brute force"
SPRAYING = "Password spraying"
MITRE = {  # MITRE ATT&CK technique for each attack type
    BRUTE_FORCE: "T1110.001 Password Guessing",
    SPRAYING: "T1110.003 Password Spraying",
}


class Attack(NamedTuple):
    ip: str
    start: datetime
    last_seen: datetime
    attempts: int             # every failure in the attack
    peak: int                 # most failures inside one window
    severity: str
    kind: str
    accounts: tuple
    breach: datetime | None   # first login that worked during the attack


def calculate_severity(peak, breached=False):
    if breached or peak >= 20:
        return "Critical"
    if peak >= 10:
        return "High"
    return "Medium"


def split_attacks(failures, window):
    """Split sorted failures wherever the address was quiet for longer than the window."""
    groups = []
    for event in failures:
        if groups and event.time - groups[-1][-1].time <= window:
            groups[-1].append(event)
        else:
            groups.append([event])
    return groups


def measure(times, threshold, window):
    """Return the peak failures in any window, and when the threshold was first reached."""
    peak, reached, start = 0, None, 0
    for end, time in enumerate(times):
        while time - times[start] > window:
            start += 1
        peak = max(peak, end - start + 1)
        if reached is None and peak >= threshold:
            reached = time
    return peak, reached


def attack_kind(failures):
    """Spraying tries a few passwords on many accounts. Brute force does the opposite."""
    accounts = {event.user for event in failures if event.user}
    if len(accounts) >= SPRAY_ACCOUNTS and len(failures) <= 3 * len(accounts):
        return SPRAYING
    return BRUTE_FORCE


def detect(events, threshold=THRESHOLD, window=WINDOW):
    """Return every attack, oldest first. One address can have several."""
    failures, successes = defaultdict(list), defaultdict(list)
    for event in sorted(events, key=lambda event: event.time):
        (successes if event.success else failures)[event.ip].append(event)

    attacks = []
    for ip, failed in failures.items():
        for group in split_attacks(failed, window):
            peak, reached = measure([event.time for event in group], threshold, window)
            if reached is None:
                continue
            last = group[-1].time
            breach = next((event.time for event in successes[ip]
                           if reached <= event.time <= last + window), None)
            attacks.append(Attack(
                ip, group[0].time, last, len(group), peak,
                calculate_severity(peak, breach is not None), attack_kind(group),
                tuple(sorted({event.user for event in group if event.user})), breach))
    return sorted(attacks, key=lambda attack: attack.start)
