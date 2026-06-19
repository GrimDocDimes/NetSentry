import os
import csv
import json
import logging
import smtplib
import threading
from email.mime.text import MIMEText
import configparser

logger = logging.getLogger("netsentry.logger")

class AlertLogger:
    """Manages structured JSON/CSV logging and email notifications for NetSentry alerts."""
    def __init__(self, config_path="config.ini"):
        self.config_path = config_path
        self.load_config()
        self._init_files()

    def load_config(self):
        config = configparser.ConfigParser()
        config.read(self.config_path)
        
        self.email_alerts = config.get("General", "EmailAlerts", fallback="False").lower() == "true"
        self.json_file = config.get("General", "AlertLogJson", fallback="netsentry_alerts.json")
        self.csv_file = config.get("General", "AlertLogCsv", fallback="netsentry_alerts.csv")
        
        # Email settings
        self.smtp_server = config.get("Email", "SMTPServer", fallback="")
        self.smtp_port = config.getint("Email", "SMTPPort", fallback=587)
        self.username = os.environ.get("EMAIL_USERNAME") or config.get("Email", "Username", fallback="")
        self.password = os.environ.get("EMAIL_PASSWORD") or config.get("Email", "Password", fallback="")
        self.recipient = config.get("Email", "To", fallback="")

    def _init_files(self):
        # CSV init header
        if not os.path.exists(self.csv_file):
            try:
                with open(self.csv_file, mode='w', newline='') as f:
                    writer = csv.writer(f)
                    writer.writerow(["timestamp", "rule_name", "severity", "description", "src_ip", "dst_ip", "details"])
            except Exception as e:
                logger.error(f"Error initializing CSV alert log: {e}")

    def log_alert(self, alert):
        """Logs the alert to JSON lines, CSV, and triggers email notifications if enabled."""
        alert_dict = alert.to_dict()

        # Write to JSON lines file
        try:
            with open(self.json_file, mode='a') as f:
                f.write(json.dumps(alert_dict) + "\n")
        except Exception as e:
            logger.error(f"Error writing alert to JSON: {e}")

        # Write to CSV
        try:
            with open(self.csv_file, mode='a', newline='') as f:
                writer = csv.writer(f)
                writer.writerow([
                    alert_dict["timestamp"],
                    alert_dict["rule_name"],
                    alert_dict["severity"],
                    alert_dict["description"],
                    alert_dict["src_ip"] or "",
                    alert_dict["dst_ip"] or "",
                    json.dumps(alert_dict["details"])
                ])
        except Exception as e:
            logger.error(f"Error writing alert to CSV: {e}")

        # Send email alert asynchronously
        if self.email_alerts:
            threading.Thread(target=self._send_email_async, args=(alert,), daemon=True).start()

    def _send_email_async(self, alert):
        if not self.smtp_server or not self.recipient or not self.username:
            logger.warning("SMTP configuration is incomplete. Skipping email alert.")
            return

        subject = f"NetSentry ALERT [{alert.severity}] - {alert.rule_name}"
        body = (
            f"NetSentry Intrusion Alert Triggered\n"
            f"===================================\n"
            f"Rule Triggered: {alert.rule_name}\n"
            f"Severity:       {alert.severity}\n"
            f"Timestamp:      {alert.timestamp}\n"
            f"Source IP:      {alert.src_ip}\n"
            f"Destination IP: {alert.dst_ip}\n"
            f"Description:    {alert.description}\n\n"
            f"Details:\n{json.dumps(alert.details, indent=2)}\n"
        )

        try:
            with smtplib.SMTP(self.smtp_server, self.smtp_port) as server:
                server.starttls()
                server.login(self.username, self.password)
                msg = MIMEText(body)
                msg['Subject'] = subject
                msg['From'] = self.username
                msg['To'] = self.recipient
                server.send_message(msg)
                logger.info(f"Email alert sent to {self.recipient}")
        except Exception as e:
            logger.error(f"Failed to send email alert: {e}")
