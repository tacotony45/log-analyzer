from flask import Flask, request, render_template_string
import re
import pandas as pd
from collections import Counter
import io

app = Flask(__name__)

HTML_TEMPLATE = """
<!doctype html>
<title>Log Analyzer</title>
<h1>Upload log file</h1>
<form method=post enctype=multipart/form-data>
  <input type=file name=logfile>
  <input type=submit value=Analyze>
</form>
{% if results %}
<h2>Failed Login Attempts</h2>
<ul>
  {% for ip, count in results.failed.items() %}
    <li>{{ip}}: {{count}} failed attempts</li>
  {% endfor %}
</ul>
<h2>Suspicious IPs</h2>
<ul>
  {% for ip in results.suspicious %}
    <li>{{ip}}</li>
  {% endfor %}
</ul>
{% endif %}
"""

def analyze_logs(log_data):
    logs = log_data.splitlines()

    ip_pattern = r"(\d+\.\d+\.\d+\.\d+)"
    status_pattern = r"\" (\d{3})"

    ips = []
    statuses = []

    for log in logs:
        ip_match = re.search(ip_pattern, log)
        status_match = re.search(status_pattern, log)
        if ip_match and status_match:
            ips.append(ip_match.group())
            statuses.append(status_match.group(1))

    df = pd.DataFrame({"IP": ips, "Status": statuses})

    failed_logins = df[df["Status"] == "401"]["IP"]
    failed_counts = Counter(failed_logins)

    def is_suspicious(ip):
        return not (ip.startswith("192.168.") or ip.startswith("10."))

    suspicious_ips = list({ip for ip in df["IP"] if is_suspicious(ip)})

    return {"failed": failed_counts, "suspicious": suspicious_ips}

@app.route("/", methods=["GET", "POST"])
def index():
    results = None
    if request.method == "POST":
        file = request.files.get("logfile")
        if file:
            content = file.read().decode("utf-8")
            results = analyze_logs(content)
    return render_template_string(HTML_TEMPLATE, results=results)

if __name__ == "__main__":
    app.run(debug=True)
