"""
Alert System - Real-time threat notifications via Email and Telegram.
"""
import os, sys, smtplib, logging
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from config import (ALERT_EMAIL_ENABLED, SMTP_SERVER, SMTP_PORT,
                    SMTP_USERNAME, SMTP_PASSWORD, ALERT_RECIPIENTS,
                    ALERT_TELEGRAM_ENABLED, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID)

import requests as req

log = logging.getLogger("alerts")


class AlertSystem:
    """Real-time alert dispatcher for high-risk threats."""

    def __init__(self):
        self.email_enabled = ALERT_EMAIL_ENABLED
        self.telegram_enabled = ALERT_TELEGRAM_ENABLED
        self._alert_log = []  # In-memory recent alerts for dashboard

    def check_and_alert(self, threat_data, risk_result):
        """Evaluate threat and fire alert if severity warrants it."""
        score = risk_result.get("risk_score", 0)
        level = risk_result.get("risk_level", "info")

        if level in ("critical", "high"):
            alert = {
                "threat_id": threat_data.get("id"),
                "alert_type": "high_risk_threat",
                "message": (
                    f"[{level.upper()}] {threat_data.get('title', 'Unknown')} "
                    f"— Risk: {score}/100 — Source: {threat_data.get('source', 'N/A')}"
                ),
                "severity": level,
            }
            self._dispatch(alert)
            return alert
        return None

    def _dispatch(self, alert):
        """Send alert through all enabled channels."""
        log.info(f"[Alert] {alert['severity'].upper()}: {alert['message']}")
        self._alert_log.append({**alert, "time": datetime.utcnow().isoformat()})
        if len(self._alert_log) > 200:
            self._alert_log = self._alert_log[-200:]

        if self.email_enabled:
            self._send_email(alert)
        if self.telegram_enabled:
            self._send_telegram(alert)

    def _send_email(self, alert):
        """Send alert via SMTP email."""
        if not SMTP_USERNAME or not SMTP_PASSWORD or not ALERT_RECIPIENTS:
            log.warning("[Alert] Email not configured (missing credentials/recipients).")
            return
        try:
            msg = MIMEMultipart("alternative")
            msg["From"] = SMTP_USERNAME
            msg["Subject"] = f"🚨 DarkIntel Alert: {alert['severity'].upper()} — Threat Detected"

            text_body = (
                f"THREAT ALERT\n"
                f"{'='*50}\n\n"
                f"Severity: {alert['severity'].upper()}\n"
                f"Message: {alert['message']}\n"
                f"Time: {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}\n"
                f"Type: {alert.get('alert_type', 'N/A')}\n\n"
                f"— DarkIntel Threat Intelligence Platform"
            )

            html_body = f"""
            <html><body style="font-family:Arial,sans-serif;background:#0a0e1a;color:#e2e8f0;padding:20px;">
            <div style="max-width:600px;margin:auto;background:#1a1f35;border-radius:12px;padding:24px;border:1px solid #2a3050;">
                <h2 style="color:{'#ef4444' if alert['severity']=='critical' else '#f97316'};">
                    🚨 Threat Alert — {alert['severity'].upper()}
                </h2>
                <p style="font-size:16px;">{alert['message']}</p>
                <hr style="border-color:#2a3050;">
                <p style="color:#94a3b8;font-size:12px;">
                    {datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')} — DarkIntel
                </p>
            </div>
            </body></html>
            """

            msg.attach(MIMEText(text_body, "plain"))
            msg.attach(MIMEText(html_body, "html"))

            with smtplib.SMTP(SMTP_SERVER, SMTP_PORT, timeout=15) as server:
                server.starttls()
                server.login(SMTP_USERNAME, SMTP_PASSWORD)
                for recipient in ALERT_RECIPIENTS:
                    msg["To"] = recipient
                    server.send_message(msg)
                    del msg["To"]

            log.info(f"[Alert] Email sent to {len(ALERT_RECIPIENTS)} recipients.")
        except Exception as e:
            log.error(f"[Alert] Email failed: {e}")

    def _send_telegram(self, alert):
        """Send alert via Telegram Bot API."""
        if not TELEGRAM_BOT_TOKEN or not TELEGRAM_CHAT_ID:
            log.warning("[Alert] Telegram not configured (missing token/chat_id).")
            return
        try:
            sev_emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡"}.get(alert["severity"], "🔵")
            text = (
                f"{sev_emoji} <b>DarkIntel Threat Alert</b>\n\n"
                f"<b>Severity:</b> {alert['severity'].upper()}\n"
                f"<b>Details:</b> {alert['message']}\n"
                f"<b>Time:</b> {datetime.utcnow().strftime('%H:%M:%S UTC')}\n\n"
                f"<i>— DarkIntel Platform</i>"
            )
            url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
            resp = req.post(url, json={
                "chat_id": TELEGRAM_CHAT_ID,
                "text": text,
                "parse_mode": "HTML",
            }, timeout=10)
            if resp.status_code == 200:
                log.info("[Alert] Telegram message sent.")
            else:
                log.error(f"[Alert] Telegram API error: {resp.status_code} {resp.text}")
        except Exception as e:
            log.error(f"[Alert] Telegram failed: {e}")

    def test_email(self):
        """Send a test email alert."""
        test = {"severity": "info", "message": "Test alert from DarkIntel.", "alert_type": "test"}
        self._send_email(test)
        return ALERT_EMAIL_ENABLED and bool(SMTP_USERNAME)

    def test_telegram(self):
        """Send a test Telegram message."""
        test = {"severity": "info", "message": "✅ Test alert from DarkIntel."}
        self._send_telegram(test)
        return ALERT_TELEGRAM_ENABLED and bool(TELEGRAM_BOT_TOKEN)
