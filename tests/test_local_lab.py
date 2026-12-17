"""The local lab: real-server responses simulated exactly as the three containers
answer, so the whole live path (DNS map, Host header, redirects, detection, CVE
reasoning) is exercised without Docker."""
import httpx
import pytest

from trace_easm.collectors import live as L
from trace_easm.pipeline import run
from trace_easm.scope import Scope

GRAFANA_LOGIN = ('<!DOCTYPE html><html lang="en"><head><title>Grafana</title></head><body><script nonce="">'
                 'window.grafanaBootData = {"user":{},"settings":{"appSubUrl":"","buildInfo":{"buildstamp":1633430000,'
                 '"commit":"d7f71e9eae","edition":"Open Source","env":"production","hasUpdate":false,"hideVersion":false,'
                 '"isEnterprise":false,"latestVersion":"","version":"8.2.0"}}};</script></body></html>')


PAGES = {18081: ("www", "Apache/2.4.49 (Unix)", "lab/local/www.html"),
         18082: ("portal", "nginx/1.18.0", "lab/local/portal.html"),
         18084: ("uat", "nginx/1.18.0", "lab/local/uat.html")}


def lab_servers(req, log):
    log.append((str(req.url), req.headers.get("host")))
    port, path, host = req.url.port, req.url.path, req.headers.get("host")
    if port in PAGES:
        name, server, page = PAGES[port]
        assert host == f"{name}.trace-lab.internal"
        return httpx.Response(200 if path == "/" else 404, headers={"server": server},
                              text=open(page).read() if path == "/" else "not found")
    if port == 18083:
        assert host == "status.trace-lab.internal"
        if path == "/":
            return httpx.Response(302, headers={"location": "/login"})
        if path == "/robots.txt":                       # real Grafana blocks all crawlers
            return httpx.Response(200, text="User-agent: *\nDisallow: /\n")
        if path == "/login":
            return httpx.Response(200, headers={"content-type": "text/html"}, text=GRAFANA_LOGIN)
        # real Grafana answers unknown paths (e.g. /actuator/health) with its normal page and status 200
        return httpx.Response(200, headers={"content-type": "text/html"}, text=GRAFANA_LOGIN)
    raise AssertionError(f"request outside the lab: {req.url}")


@pytest.fixture
def lab(monkeypatch):
    log, outside = [], []
    real_client = httpx.Client
    monkeypatch.setattr(httpx, "Client", lambda *a, **k: real_client(transport=httpx.MockTransport(lambda r: lab_servers(r, log))))
    monkeypatch.setattr(httpx, "get", lambda *a, **k: outside.append(a[0]))
    monkeypatch.setattr(httpx, "post", lambda *a, **k: outside.append(a[0]))
    import dns.resolver
    monkeypatch.setattr(dns.resolver, "Resolver", lambda *a, **k: (_ for _ in ()).throw(AssertionError("public DNS used")))
    for k in ("GITHUB_TOKEN", "OTX_API_KEY", "URLHAUS_AUTH_KEY"):
        monkeypatch.setenv(k, "x")                     # even with keys set, a lab must not call outside sources
    src = L.LiveSource(pause=0)
    src.req_pause = 0
    return src, log, outside


def test_local_lab_scan_end_to_end(lab):
    src, log, outside = lab
    r = run(src, Scope.load("scopes/local-lab.yaml"), scan_id="lab", mode="live")
    assets = {a["host"].split(".")[0]: a for a in r["assets"]}
    tech = {(t["host"].split(".")[0], t["product"]): t["version"] for t in r["technologies"]}
    assert tech[("www", "apache_http_server")] == "2.4.49"
    assert tech[("portal", "nginx")] == "1.18.0"
    assert tech[("status", "grafana")] == "8.2.0"
    cves = {c["cve"]: c["verdict"] for c in r["cves"]}
    assert {"CVE-2021-41773", "CVE-2021-42013", "CVE-2021-23017", "CVE-2021-43798"} <= set(cves)
    assert all(v in ("Likely", "Unknown", "Applicable") for v in cves.values())
    # the story: two hosts not in the inventory are found, and the UAT copy is recognised
    assert assets["status"]["shadow"] and assets["uat"]["shadow"]
    assert assets["www"]["environment"] == "Production" and assets["portal"]["environment"] == "Production"
    assert assets["uat"]["environment"] == "UAT"
    assert (assets["uat"].get("prod_twin") or {}).get("twin_of") == "portal.trace-lab.internal"
    assert r["summary"]["attack_paths"] > 0 and r["plan"]["steps"]
    # seen in the first real lab run (17 Dec): Grafana's catch-all page is not Spring, and
    # robots.txt alone does not make it non-production
    assert not any(t["product"] == "spring_framework" for t in r["technologies"])
    assert "CVE-2022-22965" not in cves
    assert assets["status"]["environment"] == "Production"
    assert not any(f["kind"] == "nonprod_public" and f["host"].startswith("status.") for f in r["findings"])
    trav = [p for c in r["cves"] for p in c["preconditions"] if p["type"] == "probe"]
    assert trav and all("never sends" in p["evidence"] for p in trav)
    # guardrails: only the lab containers, no exploit paths, nothing outside
    assert {u.split("/")[2] for u, _ in log} <= {"127.0.0.1:18081", "127.0.0.1:18082", "127.0.0.1:18083", "127.0.0.1:18084"}
    assert not any("passwd" in u or ".." in u or "%2e" in u.lower() for u, _ in log)
    assert outside == []
    assert r["summary"]["unreachable_hosts"] == 0


@pytest.mark.parametrize("bad", [
    {"seed_domains": ["au.bank.in"], "local_lab": {"www.au.bank.in": "127.0.0.1:80"}},           # real domain
    {"seed_domains": ["x.internal"], "local_lab": {"www.x.internal": "8.8.8.8:80"}},              # public IP
    {"seed_domains": ["x.internal"], "local_lab": {"www.x.internal": "127.0.0.1"}},               # no port
    {"seed_domains": ["x.internal"], "local_lab": {"www.other.internal": "127.0.0.1:80"}},        # outside seed
    {"seed_domains": ["x.internal"], "local_lab": {"www.x.internal": "127.0.0.1:99999"}},         # bad port
])
def test_local_lab_refuses_anything_that_could_reach_the_internet(bad):
    with pytest.raises(ValueError):
        Scope.validate_local_lab(bad["local_lab"], bad["seed_domains"])


def test_own_lab_authorisation_cannot_unlock_a_real_domain():
    s = Scope.quick("au.bank.in")
    s.authorisation = {"type": "own_lab", "reference": "pretend lab"}
    assert not s.verify_ownership([])
    assert "only valid for reserved lab domains" in s.audit[-1]["reason"]
    assert not s.allow_http("home_page", "www.au.bank.in")