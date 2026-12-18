"""Send monitoring alerts to the team's own channels: Slack, Microsoft Teams, email or any webhook.

Everything is configured with environment variables, so no address or secret is ever written to
the repository, the database or the dashboard:

    TRACE_SLACK_WEBHOOK   Slack incoming-webhook URL (https://hooks.slack.com/...)
    TRACE_TEAMS_WEBHOOK   Teams Workflows webhook URL ("Post to a channel when a webhook request is received")
    TRACE_ALERT_WEBHOOK   any other https endpoint; receives the alerts as JSON
    TRACE_SMTP_HOST, TRACE_SMTP_PORT (587), TRACE_SMTP_USER, TRACE_SMTP_PASSWORD,
    TRACE_ALERT_EMAIL_FROM, TRACE_ALERT_EMAIL_TO (comma separated)   email over STARTTLS
    TRACE_ALERT_MIN       "high" or "medium" (default): the lowest severity that is sent

What is sent: the target, the scan id and each alert line as the dashboard shows it. Those lines
already have secrets masked (a leaked password is never in them). A failed send is printed and
never stops monitoring.
"""
from __future__ import annotations

import os
import re
import smtplib
import ssl
from email.message import EmailMessage

import httpx

SEV_ORDER = {"high": 0, "medium": 1, "low": 2}
UA = "TRACE-alerts/1.0"


def _min_sev() -> int:
    return SEV_ORDER.get(os.environ.get("TRACE_ALERT_MIN", "medium").strip().lower(), 1)


def channels() -> list[str]:
    out = []
    if os.environ.get("TRACE_SLACK_WEBHOOK"):
        out.append("slack")
    if os.environ.get("TRACE_TEAMS_WEBHOOK"):
        out.append("teams")
    if os.environ.get("TRACE_ALERT_WEBHOOK"):
        out.append("webhook")
    if os.environ.get("TRACE_SMTP_HOST") and os.environ.get("TRACE_ALERT_EMAIL_TO"):
        out.append("email")
    return out


def _https(url: str) -> str:
    if not url.lower().startswith("https://"):
        raise ValueError("webhook URL must start with https://")
    return url


def _lines(alerts: list[dict]) -> list[str]:
    return [f"[{a.get('severity', '').upper()}] {a.get('detail', '')}" for a in alerts]


def _slack(url: str, title: str, alerts: list[dict], link: str | None) -> None:
    text = f"*{title}*\n" + "\n".join("• " + l for l in _lines(alerts)) + (f"\n<{link}|Open the TRACE dashboard>" if link else "")
    r = httpx.post(_https(url), json={"text": text}, timeout=10, headers={"User-Agent": UA})
    r.raise_for_status()


def _teams(url: str, title: str, alerts: list[dict], link: str | None) -> None:
    body = [{"type": "TextBlock", "text": title, "weight": "Bolder", "size": "Medium", "wrap": True}]
    body += [{"type": "TextBlock", "text": l, "wrap": True, "spacing": "Small",
              "color": "Attention" if l.startswith("[HIGH]") else "Warning"} for l in _lines(alerts)]
    card = {"type": "AdaptiveCard", "$schema": "http://adaptivecards.io/schemas/adaptive-card.json", "version": "1.4", "body": body}
    if link:
        card["actions"] = [{"type": "Action.OpenUrl", "title": "Open the TRACE dashboard", "url": link}]
    payload = {"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "content": card}]}
    r = httpx.post(_https(url), json=payload, timeout=10, headers={"User-Agent": UA})
    r.raise_for_status()


def _webhook(url: str, title: str, alerts: list[dict], link: str | None, meta: dict) -> None:
    r = httpx.post(_https(url), json={"source": "TRACE", "title": title, "alerts": alerts, "dashboard": link, **meta},
                   timeout=10, headers={"User-Agent": UA})
    r.raise_for_status()


def _email(title: str, alerts: list[dict], link: str | None) -> None:
    host = os.environ["TRACE_SMTP_HOST"]
    port = int(os.environ.get("TRACE_SMTP_PORT", "587"))
    to = [x.strip() for x in os.environ["TRACE_ALERT_EMAIL_TO"].split(",") if x.strip()]
    msg = EmailMessage()
    msg["Subject"] = title
    msg["From"] = os.environ.get("TRACE_ALERT_EMAIL_FROM") or os.environ.get("TRACE_SMTP_USER") or "trace@localhost"
    msg["To"] = ", ".join(to)
    msg.set_content("\n".join(_lines(alerts)) + (f"\n\nOpen the TRACE dashboard: {link}" if link else "") +
                    "\n\nSent by TRACE monitoring. Secrets in alerts are masked.")
    with smtplib.SMTP(host, port, timeout=15) as s:
        s.starttls(context=ssl.create_default_context())
        if os.environ.get("TRACE_SMTP_USER"):
            s.login(os.environ["TRACE_SMTP_USER"], os.environ.get("TRACE_SMTP_PASSWORD", ""))
        s.send_message(msg)


def _safe(e: Exception) -> str:
    """An error without the webhook URL or credentials in it (a webhook URL is itself a secret)."""
    if isinstance(e, httpx.HTTPStatusError):
        return f"HTTP {e.response.status_code}"
    if isinstance(e, smtplib.SMTPAuthenticationError):
        return "SMTP login refused"
    msg = re.sub(r"https?://\S+", "<url>", str(e))
    for k in ("TRACE_SLACK_WEBHOOK", "TRACE_TEAMS_WEBHOOK", "TRACE_ALERT_WEBHOOK", "TRACE_SMTP_PASSWORD"):
        v = os.environ.get(k)
        if v:
            msg = msg.replace(v, "<hidden>")
    return f"{type(e).__name__}: {msg[:120]}"


def send(alerts: list[dict], target: str, scan_id: str = "", test: bool = False) -> dict:
    """Send alerts at or above TRACE_ALERT_MIN to every configured channel. Returns what happened."""
    keep = [a for a in alerts if SEV_ORDER.get(a.get("severity", "low"), 2) <= _min_sev()]
    chans = channels()
    if not keep or not chans:
        return {"sent": [], "failed": [], "skipped": "no alerts at the chosen severity" if not keep else "no channel configured"}
    n_high = sum(1 for a in keep if a.get("severity") == "high")
    title = ("TRACE test alert: " if test else "TRACE: ") + f"{len(keep)} alert{'s' if len(keep) != 1 else ''}" + \
        (f" ({n_high} high)" if n_high else "") + f" on {target}"
    link = os.environ.get("TRACE_DASHBOARD_URL") or None
    sent, failed = [], []
    for ch in chans:
        try:
            if ch == "slack":
                _slack(os.environ["TRACE_SLACK_WEBHOOK"], title, keep, link)
            elif ch == "teams":
                _teams(os.environ["TRACE_TEAMS_WEBHOOK"], title, keep, link)
            elif ch == "webhook":
                _webhook(os.environ["TRACE_ALERT_WEBHOOK"], title, keep, link, {"target": target, "scan_id": scan_id})
            elif ch == "email":
                _email(title, keep, link)
            sent.append(ch)
        except Exception as e:  # noqa: BLE001  (an alert channel must never stop monitoring)
            failed.append(f"{ch}: {_safe(e)}")
    return {"sent": sent, "failed": failed, "skipped": None}


__all__ = ["send", "channels"]