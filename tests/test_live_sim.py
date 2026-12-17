"""A whole live scan against a simulated internet (fictional hosts).

Guards against regressions in the things a real scan of a bank depends on:
passive scans send no requests, authorised scans touch only in-scope hosts,
redirects to payment gateways are not followed, look-alike and other-company
domains are never claimed as owned, and live threat-intel findings survive.
"""
import httpx
import pytest

from trace_easm.collectors import live as L
from trace_easm.pipeline import run
from trace_easm.scope import Scope

SEED = "demo-bank.example"
CT = [{"id": 1, "sans": ["www.demo-bank.example", "netbanking.demo-bank.example", "uat-netbanking.demo-bank.example"], "issuer": "R3", "not_before": "2026-11-01", "not_after": "2027-02-01"},
      {"id": 2, "sans": ["api.demo-bank.example", "dev-api.demo-bank.example"], "issuer": "R3", "not_before": "2026-11-01", "not_after": "2027-02-01"},
      {"id": 3, "sans": ["demobank-kyc.example"], "issuer": "R3", "not_before": "2026-12-01", "not_after": "2027-03-01"},       # look-alike
      {"id": 4, "sans": ["shop.demo-banks-ltd.example"], "issuer": "R3", "not_before": "2026-10-01", "not_after": "2027-01-01"}, # other company
      {"id": 5, "sans": ["demobank.saas-desk.example"], "issuer": "R3", "not_before": "2026-10-01", "not_after": "2027-01-01"}]  # bank SaaS
DNS = {SEED: "10.0.0.1", "www.demo-bank.example": "10.0.0.1", "netbanking.demo-bank.example": "10.0.0.2",
       "uat-netbanking.demo-bank.example": "10.0.0.3", "api.demo-bank.example": "10.0.0.4", "dev-api.demo-bank.example": "10.0.0.5",
       "demobank-kyc.example": "10.9.9.9", "shop.demo-banks-ltd.example": "10.8.8.8", "demobank.saas-desk.example": "10.7.7.7",
       "demobank.com": "10.6.6.6", "staging-api.demo-bank.example": "10.0.0.6"}
PAGES = {"www.demo-bank.example": ("Demo Bank | Personal Banking", "nginx/1.18.0"),
         "netbanking.demo-bank.example": ("Demo Bank NetBanking Login", "Apache/2.4.49 (Unix)"),
         "uat-netbanking.demo-bank.example": ("UAT - Demo Bank NetBanking Login", "Apache/2.4.49 (Unix)"),
         "api.demo-bank.example": ("Demo Bank API", "nginx/1.18.0"), "dev-api.demo-bank.example": ("Demo Bank API (dev)", "Werkzeug/2.2.2 Python/3.10.4"),
         "staging-api.demo-bank.example": ("Demo Bank API staging", "nginx/1.18.0"),
         "demobank.saas-desk.example": ("Demo Bank Support", "cloudflare")}
contacted = []

def handler(req):
    h = req.url.host; contacted.append(h + req.url.path)
    if h not in PAGES:
        return httpx.Response(200, text="<title>Somebody else</title>")
    if req.url.path == "/pay":
        return httpx.Response(302, headers={"location": "https://secure.paygateway.example/checkout"})
    t, srv = PAGES[h]
    if req.url.path == "/":
        return httpx.Response(200, headers={"server": srv, "content-type": "text/html"},
            text=f'<html><head><title>{t}</title><script src="/static/app.js"></script></head><body>Demo Bank <a href="/pay">Pay</a></body></html>')
    if req.url.path == "/static/app.js":
        return httpx.Response(200, text='fetch("/api/v1/accounts");fetch("/api/v2/payments")')
    if req.url.path == "/openapi.json" and h == "api.demo-bank.example":
        return httpx.Response(200, json={"openapi": "3.0.0", "paths": {"/api/v1/accounts": {}}})
    return httpx.Response(404, text="not found")

class Sim(L.LiveSource):
    def ct_search(self, q): return CT
    def resolver(self):
        def q(host, rtype):
            if rtype == "A" and host in DNS: return [DNS[host]]
            if rtype == "TXT": return []
            if rtype == "NS" and host == SEED: return ["ns1.demo-bank.example"]
            return []
        def resolve(host):
            return {"A": [DNS[host]], "status": "NOERROR"} if host in DNS else None
        resolve.q = q
        return resolve



def _scan(scope, monkeypatch):
    contacted.clear()
    src = Sim(pause=0)
    src.req_pause = 0
    client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    monkeypatch.setattr(httpx, "Client", lambda *a, **k: client)
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    monkeypatch.setenv("TRACE_DNS_PAUSE", "0")
    for k in ("OTX_API_KEY", "URLHAUS_AUTH_KEY", "TRACE_INTEL_FEED"):
        monkeypatch.delenv(k, raising=False)
    return run(src, scope, scan_id="sim", mode="live")


def test_passive_live_scan(monkeypatch):
    r = _scan(Scope.quick(SEED), monkeypatch)
    assert contacted == []                                            # not one request to any host
    owned = {a["host"] for a in r["assets"]}
    assert "netbanking.demo-bank.example" in owned
    assert "demobank-kyc.example" not in owned                        # phishing site is not "ours"
    assert "shop.demo-banks-ltd.example" not in owned                 # nor is another company
    titles = [l["title"] for l in r["threat_intel"]["leads"] if l["status"] == "Lead"]
    assert any("demobank-kyc.example" in t for t in titles)          # but it is reported as a lead
    assert any("demobank.com" in t for t in titles)                  # registered typosquat survives


def test_authorised_live_scan(monkeypatch):
    s = Scope.quick(SEED, authorised_by="Simulated approval", approve_hosts=["demobank.saas-desk.example"])
    r = _scan(s, monkeypatch)
    hosts = {c.split("/")[0] for c in contacted}
    assert hosts and all(h == SEED or h.endswith("." + SEED) or h == "demobank.saas-desk.example" for h in hosts)
    assert not any("paygateway" in c for c in contacted)
    assert r["summary"]["technologies"] > 0 and r["summary"]["cve_flagged"] > 0
    assert {a["host"] for a in r["assets"]} >= {"demobank.saas-desk.example", "api.demo-bank.example"}


def test_failed_certificate_search_never_hides_known_assets(monkeypatch):
    """A full scan re-checks the names it already knows, so crt.sh being down cannot make assets vanish."""
    monkeypatch.setenv("TRACE_ALLOW_EXTERNAL_LLM", "0")
    odd = "zq7-portal.demo-bank.example"          # a name only certificate logs reveal (no wordlist guesses it)
    monkeypatch.setitem(DNS, odd, "10.0.0.7")

    class Up(Sim):
        def ct_search(self, q): return CT + [{"id": 9, "sans": [odd], "issuer": "R3", "not_before": "2026-11-01", "not_after": "2027-02-01"}]
    first = run(Up(pause=0), Scope.quick(SEED), scan_id="a", mode="live")
    assert odd in {a["host"] for a in first["assets"]}

    class Down(Sim):
        def ct_search(self, q): return []          # certificate logs unavailable
    second = run(Down(pause=0, known_from=first), Scope.quick(SEED), prev=first, scan_id="b", mode="live")
    assert {a["host"] for a in second["assets"]} == {a["host"] for a in first["assets"]}
    assert not [c for c in second["changes"] if "gone" in c["detail"].lower() or c.get("kind") == "removed"]


def test_cert_spotter_budget_is_shared_and_capped(monkeypatch, tmp_path):
    from trace_easm import store
    monkeypatch.setattr(store, "DB", tmp_path / "t.db")
    monkeypatch.setenv("TRACE_CERTSPOTTER_PER_HOUR", "3")
    a, b = L.LiveSource(pause=0), L.LiveSource(pause=0)    # two processes' worth of sources
    assert [a._certspotter_allowed(), b._certspotter_allowed(), a._certspotter_allowed()] == [True] * 3
    assert b._certspotter_allowed() is False and a._certspotter_allowed() is False