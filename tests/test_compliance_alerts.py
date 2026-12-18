"""Regulatory mapping and alert channels."""
from pathlib import Path

import httpx
import pytest

from trace_easm import notify
from trace_easm.collectors.lab import LabSource
from trace_easm.engines import compliance
from trace_easm.pipeline import run
from trace_easm.scope import Scope

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


@pytest.fixture(scope="module")
def scan():
    return run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="c1")


def ctl(res, letter):
    return next(c for c in res["compliance"]["controls"] if c["section"] == letter)


# ---------------------------------------------------------------- compliance
def test_every_scan_carries_the_mapping_with_official_section_titles(scan):
    c = scan["compliance"]
    assert [x["section"] for x in c["controls"]] == list(compliance.CONTROLS)
    assert ctl(scan, "A")["title"] == "Inventory Management of Information Assets"
    assert ctl(scan, "Q")["title"] == "Third-Party Arrangements"
    assert "not that the control is met" in c["framework"]["caveat"]


def test_findings_land_under_the_right_controls(scan):
    shadow = {a["host"] for a in scan["assets"] if a["shadow"]}
    assert shadow and shadow <= {i["host"] for i in ctl(scan, "A")["items"]}
    tk = {t["host"] for t in scan["takeovers"]}
    assert tk and tk <= {i["host"] for i in ctl(scan, "G")["items"]} and tk <= {i["host"] for i in ctl(scan, "Q")["items"]}
    kev = [c for c in scan["cves"] if c["kev"] and c["verdict"] == "Applicable"]
    assert kev and any("emergency patch" in i["what"] for i in ctl(scan, "K")["items"])
    assert ctl(scan, "K")["status"] == "Gap"


def test_corroborated_credential_leak_asks_for_an_incident_check(scan):
    creds = [l for l in scan["threat_intel"]["leads"] if l["kind"] == "credential" and l["status"] == "Corroborated"]
    assert creds
    assert any(i["title"] == creds[0]["title"] for i in scan["compliance"]["incident_checks"])
    assert ctl(scan, "L")["count"] >= 1
    assert "6 hours" in scan["compliance"]["certin"]["rule"]


def test_nothing_found_means_no_gap_seen_never_compliant():
    out = compliance.assess({})
    assert {c["status"] for c in out["controls"]} == {"No gap seen"}
    assert out["summary"]["gap"] == 0 and out["incident_checks"] == []


# ---------------------------------------------------------------- alerts
ALERTS = [{"severity": "high", "detail": "New shadow asset uat2.example: attributed at 99%"},
          {"severity": "medium", "detail": "New third party: ChatBubble"},
          {"severity": "low", "detail": "Name gone from DNS: old.example"}]


@pytest.fixture
def clean_env(monkeypatch):
    for k in ("TRACE_SLACK_WEBHOOK", "TRACE_TEAMS_WEBHOOK", "TRACE_ALERT_WEBHOOK", "TRACE_SMTP_HOST", "TRACE_ALERT_EMAIL_TO",
              "TRACE_ALERT_MIN", "TRACE_DASHBOARD_URL", "TRACE_SMTP_USER", "TRACE_SMTP_PASSWORD"):
        monkeypatch.delenv(k, raising=False)
    return monkeypatch


def capture(monkeypatch, fail=None):
    sent = []

    def post(url, json=None, **kw):
        if fail:
            raise fail
        sent.append((url, json))
        return httpx.Response(200, request=httpx.Request("POST", url))
    monkeypatch.setattr(notify.httpx, "post", post)
    return sent


def test_no_channel_means_nothing_is_sent(clean_env):
    sent = capture(clean_env)
    assert notify.send(ALERTS, "bank.example")["skipped"] == "no channel configured" and sent == []


def test_slack_and_teams_get_the_alert_lines(clean_env):
    clean_env.setenv("TRACE_SLACK_WEBHOOK", "https://hooks.slack.com/services/T/B/secret")
    clean_env.setenv("TRACE_TEAMS_WEBHOOK", "https://example.webhook.office.com/workflows/secret")
    sent = capture(clean_env)
    out = notify.send(ALERTS, "bank.example", "live_7")
    assert out["sent"] == ["slack", "teams"] and not out["failed"]
    slack = sent[0][1]["text"]
    assert "uat2.example" in slack and "ChatBubble" in slack and "old.example" not in slack   # low is below the default
    card = sent[1][1]["attachments"][0]["content"]
    assert card["type"] == "AdaptiveCard" and any("uat2.example" in b["text"] for b in card["body"])


def test_min_severity_high_sends_only_high(clean_env):
    clean_env.setenv("TRACE_ALERT_WEBHOOK", "https://alerts.example/hook")
    clean_env.setenv("TRACE_ALERT_MIN", "high")
    sent = capture(clean_env)
    notify.send(ALERTS, "bank.example", "live_7")
    assert [a["severity"] for a in sent[0][1]["alerts"]] == ["high"]


def test_plain_http_webhook_is_refused(clean_env):
    clean_env.setenv("TRACE_ALERT_WEBHOOK", "http://alerts.example/hook")
    sent = capture(clean_env)
    out = notify.send(ALERTS, "bank.example")
    assert sent == [] and out["failed"] and "https" in out["failed"][0]


def test_a_failed_send_never_reveals_the_webhook_url(clean_env):
    url = "https://hooks.slack.com/services/T/B/super-secret-token"
    clean_env.setenv("TRACE_SLACK_WEBHOOK", url)
    capture(clean_env, fail=httpx.ConnectError(f"cannot reach {url}"))
    out = notify.send(ALERTS, "bank.example")
    assert out["failed"] and "super-secret-token" not in out["failed"][0]


def test_email_goes_out_over_starttls(clean_env):
    clean_env.setenv("TRACE_SMTP_HOST", "smtp.example")
    clean_env.setenv("TRACE_ALERT_EMAIL_TO", "soc@example.com")
    seen = {}

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            seen["host"] = (host, port)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def starttls(self, context):
            seen["tls"] = True

        def send_message(self, msg):
            seen["msg"] = msg
    clean_env.setattr(notify.smtplib, "SMTP", FakeSMTP)
    out = notify.send(ALERTS, "bank.example")
    assert out["sent"] == ["email"] and seen["tls"] and seen["host"] == ("smtp.example", 587)
    assert "uat2.example" in seen["msg"].get_content()