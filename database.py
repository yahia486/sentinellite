import sqlite3


def initialize_database():
    connection = sqlite3.connect("sentinellite.db")
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_address TEXT NOT NULL,
            failed_attempts INTEGER NOT NULL,
            severity TEXT NOT NULL,
            status TEXT DEFAULT 'Open'
        )
    """)

    cursor.execute("PRAGMA table_info(security_alerts)")
    columns = cursor.fetchall()

    column_names = [column[1] for column in columns]

    if "attack_time" not in column_names:
        cursor.execute("""
        ALTER TABLE security_alerts
        ADD COLUMN attack_time TEXT
    """)

    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS unique_attack
     ON security_alerts (ip_address, attack_time)
    """)

    connection.commit()
    connection.close()


def save_alert(ip_address, failed_attempts, severity, attack_time):
    connection = sqlite3.connect("sentinellite.db")
    cursor = connection.cursor()

    cursor.execute("""
        INSERT OR IGNORE INTO security_alerts
        (ip_address, failed_attempts, severity, attack_time)
        VALUES (?, ?, ?, ?)
    """, (ip_address, failed_attempts, severity, attack_time))

    connection.commit()
    connection.close()


def get_alerts():
    connection = sqlite3.connect("sentinellite.db")
    cursor = connection.cursor()

    cursor.execute("SELECT * FROM security_alerts")

    alerts = cursor.fetchall()

    connection.close()

    return alerts

def update_alert_status(alert_id, new_status):
    connection = sqlite3.connect("sentinellite.db")
    cursor = connection.cursor()
    cursor.execute("""
    UPDATE security_alerts
    SET status = ?
    WHERE id = ?
""", (new_status, alert_id))
    
    connection.commit()
    connection.close()

def get_alert_by_id(alert_id):
    connection = sqlite3.connect("sentinellite.db")
    cursor = connection.cursor()

    cursor.execute("""
        SELECT * FROM security_alerts
        WHERE id = ?
    """, (alert_id,))

    alert = cursor.fetchone()

    connection.close()

    return alert
