import json
import os
import warnings
from datetime import datetime
from urllib3.exceptions import InsecureRequestWarning
from agents import (
    user_security_agent,
    network_security_agent,
    code_security_agent
)

import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart

# -------------------------------
# SUPPRESS SSL WARNINGS
# -------------------------------
warnings.simplefilter('ignore', InsecureRequestWarning)

# -------------------------------
# CREATE REPORTS DIRECTORY
# -------------------------------
os.makedirs("reports", exist_ok=True)

print("\n🔐 Running Multi-AI Security Agents...\n")

# -------------------------------
# RUN AGENTS
# -------------------------------
user_report = user_security_agent(inactive_days=90)
network_report = network_security_agent()
code_report = code_security_agent()

# -------------------------------
# SAVE AGENT REPORTS
# -------------------------------
with open("reports/user_report.json", "w") as f:
    json.dump(user_report, f, indent=2)

with open("reports/network_report.json", "w") as f:
    json.dump(network_report, f, indent=2)

with open("reports/code_report.json", "w") as f:
    json.dump(code_report, f, indent=2)

# -------------------------------
# ORCHESTRATOR DECISION LOGIC
# -------------------------------
alerts = []

if user_report["inactive_users"]:
    alerts.append(
        f"Inactive IAM users detected: {user_report['inactive_users']}"
    )

if network_report["open_ports"]:
    alerts.append(
        f"Open ports exposed to internet: {network_report['open_ports']}"
    )

if code_report["dependency_issues"]:
    alerts.append(
        f"Vulnerable dependencies detected: {code_report['dependency_issues']}"
    )

print("📊 Security Scan Completed\n")

# -------------------------------
# SAVE FINAL REPORT
# -------------------------------
final_report = {
    "timestamp": str(datetime.now()),
    "alerts": alerts,
    "status": "Issues Found" if alerts else "Secure"
}

with open("reports/final_security_report.json", "w") as f:
    json.dump(final_report, f, indent=2)

print("📁 Reports saved in /reports folder\n")

# -------------------------------
# EMAIL ALERT FUNCTION (GMAIL)
# -------------------------------
def send_email_alert(subject, body, recipients):
    smtp_server = "smtp.gmail.com"
    smtp_port = 587

    sender_email = "dencysharonn@gmail.com"
    sender_password = os.environ.get("GMAIL_APP_PASSWORD")

    msg = MIMEMultipart()
    msg["From"] = sender_email
    msg["To"] = ", ".join(recipients)
    msg["Subject"] = subject
    msg.attach(MIMEText(body, "plain"))

    try:
        server = smtplib.SMTP(smtp_server, smtp_port)
        server.starttls()
        server.login(sender_email, sender_password)
        server.sendmail(sender_email, recipients, msg.as_string())
        server.quit()
        print("📧 Security alert email sent successfully!")
    except Exception as e:
        print("❌ Failed to send email:", e)

# -------------------------------
# SEND ALERT EMAIL (MULTIPLE USERS)
# -------------------------------
if alerts:
    print("🚨 SECURITY ALERTS 🚨")
    for alert in alerts:
        print(" -", alert)

    subject = "SECURITY ALERTS 🚨"

    body = ""
    for alert in alerts:
        body += f"- {alert}\n"

    body += "\n📁 Reports saved in /reports folder"

    recipients = [
        "dencysharonn@gmail.com",
    ]

    send_email_alert(subject, body, recipients)
else:
    print("✅ All systems secure")
