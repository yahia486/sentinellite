from database import get_alerts, update_alert_status, get_alert_by_id
def show_menu():
    print("\n=== SentinelLite Alert Management ===")
    print("1. View all alerts")
    print("2. Investigate an alert")
    print("3. Close an alert")
    print("4. Reopen an alert")
    print("5. Exit")

    choice = input("\nSelect an option: ")

    return choice

def view_alerts():
    alerts = get_alerts()

    print("\n=== Stored Security Alerts ===")

    if not alerts:
        print("No security alerts found.")
        return

    for alert in alerts:
        print(f"ID: {alert[0]} | IP: {alert[1]} | Severity: {alert[3]} | Status: {alert[4]}")

def investigate_alert():
    try:
        alert_id = int(input("Enter Alert ID: "))
    except ValueError:
        print("Invalid Alert ID.")
        return
    
    alert = get_alert_by_id(alert_id)
    if not alert:
        print("Alert not found.")
        return
    elif alert[4] == "Investigating":
        print("This alert is already under investigation.")
        return
    elif alert[4] == "Closed":
        print("This alert has already been closed.")
        return
    
    update_alert_status(alert_id, "Investigating")
    
    print(f"Alert {alert_id} is now under investigation.")

def close_alert():
    try:
        alert_id = int(input("Enter Alert ID: "))
    except ValueError:
        print("Invalid Alert ID.")
        return
    
    alert = get_alert_by_id(alert_id)
    if not alert:
        print("Alert not found.")
        return
    elif alert[4] == "Closed":
        print("This alert has already been closed.")
        return
    update_alert_status(alert_id, "Closed")

    print(f"Alert {alert_id} is now closed.")

def reopen_alert():
    try:
        alert_id = int(input("Enter Alert ID: "))

    except ValueError:
        print("Invalid Alert ID.")
        return

    alert = get_alert_by_id(alert_id)

    if not alert:
        print("Alert not found.")
        return
    elif alert[4] == "Open":
        print("This alert is already open.")
        return
    elif alert[4] == "Investigating":
        print("This alert is currently under investigation and cannot be reopened.")
        return
    elif alert[4] == "Closed":
        update_alert_status(alert_id, "Open")
        print(f"Alert {alert_id} has been reopened.")


while True:
    selection = show_menu()
    if selection == "1":
        view_alerts()
    elif selection == "2":
        investigate_alert()
    elif selection == "3":
        close_alert()
    elif selection == "4":
        reopen_alert()
    elif selection == "5":
        print("Exiting Alert Management.")
        break
    else:
        print("Invalid option. Please choose 1, 2, 3, 4, or 5.")
