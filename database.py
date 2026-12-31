"""Store alerts and everything that happens to them."""
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path

DATABASE = os.environ.get("SENTINELLITE_DB", Path(__file__).with_name("sentinellite.db"))

# Which status can follow which. The menu and the dashboard both use these rules.
TRANSITIONS = {
    "Open": ("Investigating", "Closed"),
    "Investigating": ("Closed",),
    "Closed": ("Open",),
}
ADDED_COLUMNS = {
    "attack_time": "TEXT", "last_seen": "TEXT", "attack_type": "TEXT",
    "accounts": "TEXT DEFAULT ''", "breach_time": "TEXT",
}


@contextmanager
def connect():
    """Open the database, save on success, undo on error, and always close."""
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    try:
        with connection:
            yield connection
    finally:
        connection.close()


def initialize_database():
    """Create the tables, or upgrade a database from an older version."""
    with connect() as db:
        db.execute("""
            CREATE TABLE IF NOT EXISTS security_alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL,
                severity TEXT NOT NULL,
                status TEXT DEFAULT 'Open'
            )""")
        existing = {row["name"] for row in db.execute("PRAGMA table_info(security_alerts)")}
        for name, kind in ADDED_COLUMNS.items():
            if name not in existing:
                db.execute(f"ALTER TABLE security_alerts ADD COLUMN {name} {kind}")
        db.execute("""CREATE UNIQUE INDEX IF NOT EXISTS unique_attack
                      ON security_alerts (ip_address, attack_time)""")
        db.execute("""
            CREATE TABLE IF NOT EXISTS alert_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                alert_id INTEGER NOT NULL REFERENCES security_alerts (id),
                time TEXT NOT NULL,
                action TEXT NOT NULL,
                note TEXT NOT NULL
            )""")


def add_history(db, alert_id, action, note=""):
    db.execute("INSERT INTO alert_history (alert_id, time, action, note) VALUES (?, ?, ?, ?)",
               (alert_id, datetime.now().isoformat(" ", "seconds"), action, note))


def save_attack(attack):
    """Add or update the alert for an attack. Return new, updated, reopened or unchanged."""
    breach = attack.breach.isoformat() if attack.breach else None
    values = (attack.attempts, attack.severity, attack.last_seen.isoformat(), attack.kind,
              ", ".join(attack.accounts), breach)
    key = (attack.ip, attack.start.isoformat())
    with connect() as db:
        old = db.execute("SELECT * FROM security_alerts WHERE ip_address = ? AND attack_time = ?",
                         key).fetchone()
        if old is None:
            cursor = db.execute("""
                INSERT INTO security_alerts (failed_attempts, severity, last_seen, attack_type,
                                             accounts, breach_time, ip_address, attack_time)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)""", values + key)
            add_history(db, cursor.lastrowid, "Created", f"{attack.attempts} failed attempts")
            return "new"
        if values == (old["failed_attempts"], old["severity"], old["last_seen"],
                      old["attack_type"], old["accounts"], old["breach_time"]):
            return "unchanged"
        db.execute("""
            UPDATE security_alerts SET failed_attempts = ?, severity = ?, last_seen = ?,
                                       attack_type = ?, accounts = ?, breach_time = ?
            WHERE id = ?""", (*values, old["id"]))
        grew = attack.attempts > old["failed_attempts"] or (breach and not old["breach_time"])
        note = f"{old['failed_attempts']} to {attack.attempts} failed attempts"
        if breach and not old["breach_time"]:
            note += ", then a successful login"
        if grew and old["status"] == "Closed":
            # Closing an alert must not hide an attack that is still going.
            db.execute("UPDATE security_alerts SET status = 'Open' WHERE id = ?", (old["id"],))
            add_history(db, old["id"], "Reopened automatically", note)
            return "reopened"
        add_history(db, old["id"], "Updated", note)
        return "updated"


def change_status(alert_id, new_status, note=""):
    """Move an alert to a new status, or raise ValueError if that is not allowed."""
    with connect() as db:
        alert = db.execute("SELECT status FROM security_alerts WHERE id = ?",
                           (alert_id,)).fetchone()
        if alert is None:
            raise ValueError("Alert not found.")
        if new_status not in TRANSITIONS[alert["status"]]:
            raise ValueError(f"This alert is {alert['status']}, so it cannot be changed "
                             f"to {new_status}.")
        db.execute("UPDATE security_alerts SET status = ? WHERE id = ?", (new_status, alert_id))
        add_history(db, alert_id, new_status, note.strip())


def get_alerts():
    """Return all alerts, break-ins first, then newest first."""
    with connect() as db:
        return db.execute("""SELECT * FROM security_alerts
                             ORDER BY breach_time IS NULL, attack_time DESC, id DESC""").fetchall()


def get_alert_by_id(alert_id):
    with connect() as db:
        return db.execute("SELECT * FROM security_alerts WHERE id = ?", (alert_id,)).fetchone()


def get_history(alert_id):
    with connect() as db:
        return db.execute("""SELECT time, action, note FROM alert_history
                             WHERE alert_id = ? ORDER BY id""", (alert_id,)).fetchall()
