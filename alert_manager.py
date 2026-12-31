"""Manage alerts from the terminal."""
from database import (change_status, get_alert_by_id, get_alerts, get_history,
                      initialize_database)

ACTIONS = {"3": "Investigating", "4": "Closed", "5": "Open"}


def show_menu():
    print("\n=== SentinelLite Alert Management ===")
    print("1. View all alerts")
    print("2. View one alert and its history")
    print("3. Investigate an alert")
    print("4. Close an alert")
    print("5. Reopen an alert")
    print("6. Exit")
    return input("\nSelect an option: ").strip()


def clean(text):
    """Usernames come from the attacker, so remove terminal control characters."""
    return "".join(char if char.isprintable() else "?" for char in text or "")


def ask_for_id():
    try:
        return int(input("Enter Alert ID: "))
    except ValueError:
        print("Invalid Alert ID.")
        return None


def view_alerts():
    alerts = get_alerts()
    if not alerts:
        print("No security alerts found.")
    for alert in alerts:
        breach = " | BREAK-IN" if alert["breach_time"] else ""
        print(f"ID: {alert['id']} | IP: {alert['ip_address']} | "
              f"Attempts: {alert['failed_attempts']} | Severity: {alert['severity']} | "
              f"Status: {alert['status']}{breach}")


def view_alert():
    alert_id = ask_for_id()
    if alert_id is None:
        return
    alert = get_alert_by_id(alert_id)
    if alert is None:
        print("Alert not found.")
        return
    for name in alert.keys():
        print(f"{name}: {clean(str(alert[name] or '-'))}")
    for entry in get_history(alert_id):
        print(f"  {entry['time']}  {entry['action']}  {clean(entry['note'])}")


def update_alert(new_status):
    alert_id = ask_for_id()
    if alert_id is None:
        return
    try:
        change_status(alert_id, new_status, input("Note (optional): "))
        print(f"Alert {alert_id} is now {new_status}.")
    except ValueError as error:
        print(error)


def main():
    initialize_database()
    while True:
        choice = show_menu()
        if choice == "1":
            view_alerts()
        elif choice == "2":
            view_alert()
        elif choice in ACTIONS:
            update_alert(ACTIONS[choice])
        elif choice == "6":
            print("Exiting Alert Management.")
            return
        else:
            print("Invalid option. Please choose a number from 1 to 6.")


if __name__ == "__main__":
    main()
