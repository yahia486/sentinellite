from datetime import datetime, timedelta
from database import initialize_database, save_alert
print("=== SentinelLite Security Monitor ===")
failed_count = 0
failed_attempts = {}
threshold = 5
time_window = timedelta(minutes=5)
initialize_database()
with open("auth_logs.txt", "r") as file:
    logs = file.readlines()

def calculate_severity(attempts):
    if attempts >= 20:
        return "Critical"
    elif attempts >= 10:
        return "High"
    elif attempts >= 5:
        return "Medium"
    else:
        return "Low"
    
for log in logs:
    if "FAILED" in log:
        parts = log.split()
        ip=parts[3]
        print(ip)
        failed_count += 1
        timestamp_text = parts[0] + " " + parts[1]
        timestamp = datetime.strptime(
        timestamp_text, "%Y-%m-%d %H:%M:%S"
        )
        if ip not in failed_attempts:
            failed_attempts[ip] = []

        failed_attempts[ip].append(timestamp)
        
print(f"\nTotal failed login attempts: {failed_count}")


for ip, timestamps in failed_attempts.items():
    timestamps.sort()

    for i in range(len(timestamps) - threshold + 1):
        start_time = timestamps[i]
        end_time = timestamps[i + threshold - 1]

        difference = end_time - start_time

        if difference <= time_window: 
            attempt_count = 0

            for timestamp in timestamps:
                if start_time <= timestamp <= start_time + time_window:
                    attempt_count += 1

            if attempt_count >= threshold:
                severity = calculate_severity(attempt_count)
                print(f"ALERT: {ip} has {attempt_count} failed login attempts within 5 minutes!")
                print(f"Severity: {severity}")

                save_alert(ip, attempt_count, severity, start_time.isoformat())
                break


