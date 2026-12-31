"""SentinelLite: find login attacks in a log and save them as alerts."""
import argparse
import os
import sys
import time
from datetime import timedelta

from database import initialize_database, save_attack
from detector import MITRE, THRESHOLD, detect
from log_parser import read_log


def scan(path, threshold, window):
    """Check the whole log once and print what is new."""
    events, skipped = read_log(path)
    attacks = detect(events, threshold, window)
    failed = sum(not event.success for event in events)
    print(f"{len(events)} login events, {failed} failed, {skipped} other lines skipped, "
          f"{len(attacks)} attacks")
    for attack in attacks:
        result = save_attack(attack)
        if result == "unchanged":
            continue
        print(f"[{result.upper()}] {attack.severity}: {attack.kind} from {attack.ip}, "
              f"{attack.attempts} failed attempts since {attack.start} ({MITRE[attack.kind]})")
        if attack.breach:
            print(f"    BREAK-IN: a login from this address worked at {attack.breach}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", nargs="?", default="auth_logs.txt")
    parser.add_argument("--threshold", type=int, default=THRESHOLD,
                        help="failures that count as an attack")
    parser.add_argument("--window", type=float, default=5, help="time window in minutes")
    parser.add_argument("--watch", action="store_true", help="keep running and check for changes")
    args = parser.parse_args(argv)
    if args.threshold < 2 or not 0 < args.window <= 1440:
        parser.error("threshold must be at least 2, and window between 0 and 1440 minutes")

    print("=== SentinelLite Security Monitor ===")
    try:
        initialize_database()
        seen = None
        while True:
            info = os.stat(args.log)
            if (info.st_mtime_ns, info.st_size) != seen:
                seen = (info.st_mtime_ns, info.st_size)
                scan(args.log, args.threshold, timedelta(minutes=args.window))
            if not args.watch:
                return 0
            time.sleep(2)
    except OSError as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
