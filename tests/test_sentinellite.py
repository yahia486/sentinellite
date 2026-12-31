import contextlib
import io
import sqlite3
import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import database
import main
from detector import BRUTE_FORCE, SPRAYING, detect
from log_parser import Event, parse_line

NINE = datetime(2026, 10, 31, 9)


def attempts(count, start=0, gap=10, ip="192.0.2.1", user="", success=False):
    return [Event(NINE + timedelta(seconds=start + number * gap), success, ip, user)
            for number in range(count)]


class ParserTests(unittest.TestCase):
    def test_simple_format(self):
        event = parse_line("2026-10-31 14:01:00 FAILED 192.168.1.50")
        self.assertEqual((event.success, event.ip, event.user), (False, "192.168.1.50", ""))

    def test_sshd_format_is_converted_to_utc(self):
        event = parse_line("2026-10-31T14:00:00+04:00 web sshd[9]: Accepted publickey for sam "
                           "from 192.0.2.7 port 22 ssh2: ED25519 SHA256:abc")
        self.assertEqual(event, Event(datetime(2026, 10, 31, 10), True, "192.0.2.7", "sam"))

    def test_username_cannot_fake_the_address(self):
        event = parse_line("2026-10-31T14:00:00Z web sshd[9]: Failed password for invalid user "
                           "x from 198.51.100.1 port 1 ssh2 from 192.0.2.7 port 22 ssh2")
        self.assertEqual(event.ip, "192.0.2.7")

    def test_bad_lines_are_skipped(self):
        for line in ("", "FAILED oops", "2026-99-99 14:01:00 FAILED 192.0.2.1",
                     "2026-10-31 14:01:00 FAILED 999.1.1.1", "\x00\ufffd"):
            self.assertIsNone(parse_line(line))


class DetectorTests(unittest.TestCase):
    def test_threshold(self):
        self.assertEqual(detect(attempts(4)), [])
        self.assertEqual(detect(attempts(5))[0].severity, "Medium")

    def test_slow_failures_are_not_an_attack(self):
        self.assertEqual(detect(attempts(20, gap=600)), [])

    def test_second_attack_from_same_address_is_found(self):
        found = detect(attempts(5) + attempts(50, start=36000, gap=2))
        self.assertEqual([(a.attempts, a.severity) for a in found], [(5, "Medium"), (50, "Critical")])

    def test_severity_uses_the_busiest_window(self):
        attack = detect(attempts(5, gap=60) + attempts(40, start=330, gap=2))[0]
        self.assertEqual((attack.attempts, attack.severity), (45, "Critical"))

    def test_login_after_attack_is_a_breach(self):
        attack = detect(attempts(8) + attempts(1, start=80, success=True))[0]
        self.assertEqual(attack.severity, "Critical")
        self.assertEqual(attack.breach, NINE + timedelta(seconds=80))

    def test_unrelated_logins_are_not_a_breach(self):
        for login in (attempts(1, start=-60, success=True), attempts(1, start=900, success=True),
                      attempts(1, start=80, success=True, ip="192.0.2.2"),
                      attempts(1, start=15, success=True)):
            self.assertIsNone(detect(attempts(8) + login)[0].breach)

    def test_spraying_and_brute_force_are_told_apart(self):
        spray = [e for n in range(6) for e in attempts(1, start=n * 5, user=f"user{n}")]
        self.assertEqual(detect(spray)[0].kind, SPRAYING)
        self.assertEqual(detect(attempts(30, user="root"))[0].kind, BRUTE_FORCE)


class DatabaseCase(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.addCleanup(setattr, database, "DATABASE", database.DATABASE)
        self.folder = Path(folder.name)
        database.DATABASE = self.folder / "test.db"


class DatabaseTests(DatabaseCase):
    def save(self, events):
        return [database.save_attack(attack) for attack in detect(events)]

    def test_growing_attack_updates_its_alert(self):
        database.initialize_database()
        self.assertEqual(self.save(attempts(6)), ["new"])
        self.assertEqual(self.save(attempts(6)), ["unchanged"])
        self.assertEqual(self.save(attempts(40)), ["updated"])
        alerts = database.get_alerts()
        self.assertEqual(len(alerts), 1)
        self.assertEqual((alerts[0]["failed_attempts"], alerts[0]["severity"]), (40, "Critical"))

    def test_closed_alert_reopens_if_attack_continues(self):
        database.initialize_database()
        self.save(attempts(6))
        database.change_status(1, "Closed", "looks harmless")
        self.assertEqual(self.save(attempts(6)), ["unchanged"])
        self.assertEqual(self.save(attempts(7)), ["reopened"])
        self.assertEqual(database.get_alert_by_id(1)["status"], "Open")
        self.assertEqual([entry["action"] for entry in database.get_history(1)],
                         ["Created", "Closed", "Reopened automatically"])

    def test_status_rules(self):
        database.initialize_database()
        self.save(attempts(6))
        with self.assertRaises(ValueError):
            database.change_status(1, "Open")
        with self.assertRaises(ValueError):
            database.change_status(99, "Closed")
        database.change_status(1, "Investigating")
        with self.assertRaises(ValueError):
            database.change_status(1, "Open")

    def test_first_version_database_is_upgraded(self):
        connection = sqlite3.connect(database.DATABASE)
        connection.execute("""CREATE TABLE security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ip_address TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL, severity TEXT NOT NULL, status TEXT DEFAULT 'Open')""")
        connection.execute("""INSERT INTO security_alerts (ip_address, failed_attempts, severity)
                              VALUES ('192.0.2.1', 5, 'Medium')""")
        connection.commit()
        connection.close()
        database.initialize_database()
        database.initialize_database()
        self.assertEqual(database.get_alerts()[0]["ip_address"], "192.0.2.1")
        self.assertEqual(self.save(attempts(6)), ["new"])


class ProgramTests(DatabaseCase):
    def scan(self, log):
        output = io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(output):
            code = main.main([str(log)])
        return code, output.getvalue()

    def test_sample_logs(self):
        self.assertIn("3 attacks", self.scan(ROOT / "auth_logs.txt")[1])
        code, output = self.scan(ROOT / "ssh_sample.log")
        self.assertEqual(code, 0)
        self.assertIn("BREAK-IN", output)
        self.assertIn("Password spraying", output)

    def test_missing_log(self):
        self.assertEqual(self.scan(self.folder / "none.log")[0], 2)

    def test_dashboard(self):
        try:
            from streamlit.testing.v1 import AppTest
        except ImportError:
            self.skipTest("streamlit is not installed")
        page = AppTest.from_file(str(ROOT / "dashboard.py"), default_timeout=60).run()
        self.assertFalse(page.exception)
        self.scan(ROOT / "ssh_sample.log")
        page.run()
        self.assertFalse(page.exception)
        self.assertTrue(page.button(key="Reopen").disabled)
        page.button(key="Investigate").click().run()
        self.assertFalse(page.exception)
        self.assertIn("is now Investigating", page.success[0].value)


if __name__ == "__main__":
    unittest.main()
