import re
import pandas as pd
from collections import Counter

print("Starting Log Analyzer...")

try:
    with open("sample.log", "r") as file:
        logs = file.readlines()
    print(f"Loaded {len(logs)} log lines.")
except FileNotFoundError:
    print("Error: 'sample.log' file not found.")
    exit(1)

ip_pattern = r"(\d+\.\d+\.\d+\.\d+)"
status_pattern = r"\" (\d{3})"

ips = []
statuses = []

for log in logs:
    ip_match = re.search(ip_pattern, log)
    status_match = re.search(status_pattern, log)
    if ip_match and status_match:
        ips.append(ip_match.group())
        statuses.append(status_match.group(1))  # Extract the 3-digit status code

if not ips:
    print("No IP addresses found in logs.")
    exit(1)

df = pd.DataFrame({"IP": ips, "Status": statuses})

# Count failed login attempts (status code 401)
failed_logins = df[df["Status"] == "401"]["IP"]
failed_counts = Counter(failed_logins)

print("\n=== Failed Login Attempts ===")
for ip, count in failed_counts.items():
    print(f"{ip}: {count} failed attempts")

# Detect suspicious IPs (not in private ranges)
def is_suspicious(ip):
    return not (ip.startswith("192.168.") or ip.startswith("10."))

suspicious_ips = [ip for ip in df["IP"] if is_suspicious(ip)]

print("\n=== Suspicious IPs Detected ===")
if suspicious_ips:
    for ip in set(suspicious_ips):
        print(ip)
else:
    print("No suspicious IPs detected.")

# Save report to CSV
df.to_csv("report.csv", index=False)
print("\nReport saved as report.csv")

