import streamlit as st
from database import get_alerts, get_alert_by_id, update_alert_status
import pandas as pd
st.set_page_config(
    page_title="SentinelLite SOC",
    page_icon="🛡️",
    layout="wide"
)

st.title("🛡️ SentinelLite")
st.subheader("Security Operations Center Dashboard")

st.write("Welcome to SentinelLite Security Monitoring System!")

st.header("Security Alerts")

alerts = get_alerts()
total_alerts = len(alerts)
if alerts:
    df = pd.DataFrame(
        alerts,
        columns=[
            "Alert ID",
            "IP Address",
            "Failed Attempts",
            "Severity",
            "Status",
            "Attack Time"
        ]
    )

    st.dataframe(
        df,
        use_container_width=True
    )
else:
    st.info("No security alerts found.")

critical_alerts = sum(1 for alert in alerts if alert[3] == "Critical")
high_alerts = sum(1 for alert in alerts if alert[3] == "High")
medium_alerts = sum(1 for alert in alerts if alert[3] == "Medium")

open_alerts = sum(1 for alert in alerts if alert[4] == "Open")
investigating_alerts = sum(1 for alert in alerts if alert[4] == "Investigating")
closed_alerts = sum(1 for alert in alerts if alert[4] == "Closed")

st.header("Security Overview")

col1, col2, col3, col4 = st.columns(4)

with col1:
    st.metric("Total Alerts", total_alerts)

with col2:
    st.metric("🔴 Critical", critical_alerts)

with col3:
    st.metric("🟠 High", high_alerts)

with col4:
    st.metric("🟡 Medium", medium_alerts)


severity_data = {
    "Critical": critical_alerts,
    "High": high_alerts,
    "Medium": medium_alerts
}
severity_df = pd.DataFrame(
    list(severity_data.items()),
    columns=["Severity", "Count"]
)

status_data = {
    "Open": open_alerts,
    "Investigating": investigating_alerts,
    "Closed": closed_alerts
}

status_df = pd.DataFrame(
    list(status_data.items()),
    columns=["Status", "Count"]
)
chart_col1, chart_col2 = st.columns(2, gap="medium")

# LEFT CHART
with chart_col1:
    st.header("Alerts by Severity")

    st.bar_chart(
        severity_df,
        x="Severity",
        y="Count",
        height=350
    )

# RIGHT CHART
with chart_col2:
    st.header("Alert Status Overview")

    st.bar_chart(
        status_df,
        x="Status",
        y="Count",
        height=350
    )




st.header("Alert Management")

if alerts:
    alert_ids = [alert[0] for alert in alerts]

    selected_id = st.selectbox(
        "Select an Alert ID",
        alert_ids
    )

    selected_alert = get_alert_by_id(selected_id)

    st.subheader("📋 Alert Details")

    if selected_alert:
        st.info(f"🌐 IP Address: {selected_alert[1]}")
        st.write(f"**Failed Attempts:** {selected_alert[2]}")
        st.write(f"**Severity:** {selected_alert[3]}")
        st.write(f"**Status:** {selected_alert[4]}")
        st.write(f"**Attack Time:** {selected_alert[5] or 'Unknown'}")

    col1, col2, col3 = st.columns(3, gap="large")

    with col1:
        investigate_button = st.button("Investigate", use_container_width=True, type="primary", key="investigate_button")
        if investigate_button:
            if selected_alert[4] == "Open":
                update_alert_status(selected_id, "Investigating")
                st.success("Alert is now under investigation!")
                st.rerun()

            else:
                st.warning("Only open alerts can be investigated.")

    with col2:
        close_button = st.button("Close", use_container_width=True, type="primary", key="close_button")
        if close_button:
            if selected_alert[4] != "Closed":
                update_alert_status(selected_id, "Closed")
                st.rerun()

            else:
                st.warning("This alert is already closed.")

    with col3:
        reopen_button = st.button("Reopen", use_container_width=True, type="primary", key="reopen_button")
        if reopen_button:
            if selected_alert[4] == "Closed":
                update_alert_status(selected_id, "Open")
                st.rerun()

            else:
                st.warning("Only closed alerts can be reopened.")
else:
    st.info("No alerts available to manage.")
