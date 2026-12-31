"""SentinelLite dashboard. Run with: streamlit run dashboard.py"""
import pandas as pd
import streamlit as st

from database import (TRANSITIONS, change_status, get_alert_by_id, get_alerts, get_history,
                      initialize_database)
from detector import MITRE

COLUMNS = {
    "id": "Alert ID", "ip_address": "IP Address", "attack_type": "Attack Type",
    "failed_attempts": "Failed Attempts", "severity": "Severity", "status": "Status",
    "attack_time": "Started", "last_seen": "Last Seen", "breach_time": "Break-in",
}
SEVERITIES = ["Critical", "High", "Medium"]
BUTTONS = {"Investigating": "Investigate", "Closed": "Close", "Open": "Reopen"}

st.set_page_config(page_title="SentinelLite SOC", page_icon="🛡️", layout="wide")
st.title("🛡️ SentinelLite")
st.subheader("Security Operations Center Dashboard")

initialize_database()
alerts = pd.DataFrame([dict(alert) for alert in get_alerts()], columns=list(COLUMNS))

# A message saved before the page reloads would otherwise never be seen.
if message := st.session_state.pop("message", None):
    st.success(message)
if alerts.empty:
    st.info("No security alerts found. Run main.py to scan a log.")
    st.stop()

breaches = int(alerts["breach_time"].notna().sum())
if breaches:
    st.error(f"{breaches} attack(s) were followed by a successful login. Check these first.")

metrics = [("Total Alerts", len(alerts)), ("🚨 Break-ins", breaches)]
metrics += [(f"{icon} {name}", int((alerts["severity"] == name).sum()))
            for icon, name in zip("🔴🟠🟡", SEVERITIES)]
for column, (label, value) in zip(st.columns(len(metrics)), metrics):
    column.metric(label, value)

st.header("Security Alerts")
left, right = st.columns(2)
severity = left.multiselect("Severity", SEVERITIES, key="severity")
status = right.multiselect("Status", list(TRANSITIONS), key="status")
shown = alerts
if severity:
    shown = shown[shown["severity"].isin(severity)]
if status:
    shown = shown[shown["status"].isin(status)]
st.dataframe(shown.rename(columns=COLUMNS), hide_index=True, width="stretch")

left, right = st.columns(2, gap="medium")
left.subheader("Failed Attempts by Address")
left.bar_chart(alerts.groupby("ip_address")["failed_attempts"].sum())
right.subheader("Alert Status")
right.bar_chart(alerts["status"].value_counts().reindex(list(TRANSITIONS), fill_value=0))

st.header("Alert Management")
if shown.empty:
    st.info("No alerts match the filters.")
    st.stop()

alert_id = int(st.selectbox("Select an Alert ID", shown["id"].tolist()))
alert = get_alert_by_id(alert_id)
if alert["breach_time"]:
    st.error(f"A login from this address worked at {alert['breach_time']}. "
             "Reset the account and review what it did.")

# Usernames come from the attacker. st.text shows them as plain text, not as Markdown.
left, right = st.columns(2)
left.text(f"IP address: {alert['ip_address']}\n"
          f"Attack type: {alert['attack_type'] or 'Unknown'}\n"
          f"MITRE ATT&CK: {MITRE.get(alert['attack_type'], 'Unknown')}\n"
          f"Accounts tried: {alert['accounts'] or 'Not in the log'}")
right.text(f"Failed attempts: {alert['failed_attempts']}\n"
           f"Severity: {alert['severity']}\n"
           f"Status: {alert['status']}\n"
           f"Started: {alert['attack_time'] or 'Unknown'}")

note = st.text_input("Note (optional)", key=f"note_{alert_id}", max_chars=500)
for column, (new_status, label) in zip(st.columns(len(BUTTONS)), BUTTONS.items()):
    allowed = new_status in TRANSITIONS[alert["status"]]
    if column.button(label, key=label, disabled=not allowed, width="stretch"):
        try:
            change_status(alert_id, new_status, note)
            st.session_state["message"] = f"Alert {alert_id} is now {new_status}."
        except ValueError as error:  # someone else changed it first
            st.session_state["message"] = str(error)
        st.rerun()

st.subheader("History")
st.dataframe(pd.DataFrame([dict(entry) for entry in get_history(alert_id)],
                          columns=["time", "action", "note"]), hide_index=True, width="stretch")
