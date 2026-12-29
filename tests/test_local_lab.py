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
        files = {(18082, "/app.js"): "lab/local/portal-app.js", (18082, "/openapi.json"): "lab/local/portal-openapi.json",
                 (18084, "/graphql"): "lab/local/uat-graphql.json"}     # as mounted by scripts/local_lab.sh
        if (port, path) in files:
            return httpx.Response(200, headers={"server": server}, text=open(files[(port, path)]).read())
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
    if port == 18085:
        assert host == "dev.trace-lab.internal"
        return httpx.Response(200 if path == "/" else 404, headers={"server": "nginx/1.18.0"},
                              text=open("lab/local/dev.html").read() if path == "/" else "not found")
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
    running = {"18081", "18082", "18083", "18084"}            # the dev server (18085) is off unless a test starts it
    src.lab_running = lambda target: target.rsplit(":", 1)[1] in running
    src.running = running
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


def test_monitoring_alerts_when_a_forgotten_dev_server_appears(lab, tmp_path, monkeypatch):
    """The demo story: monitoring is running, someone starts a dev server, the next scan alerts."""
    from trace_easm import store
    monkeypatch.setattr(store, "DB", tmp_path / "m.db")
    src, log, outside = lab
    first = run(src, Scope.load("scopes/local-lab.yaml"), scan_id="m1", mode="live")
    assert "dev.trace-lab.internal" not in {a["host"] for a in first["assets"]}   # off: does not exist
    src.running.add("18085")                                                        # local_lab.sh add-dev
    second = run(src, Scope.load("scopes/local-lab.yaml"), prev=first, scan_id="m2", mode="live")
    alerts = [c for c in second["changes"] if c["severity"] in ("high", "medium")]
    assert any("dev.trace-lab.internal" in c["detail"] and c["type"] == "new_asset" for c in alerts)
    dev = [a for a in second["assets"] if a["host"] == "dev.trace-lab.internal"][0]
    assert dev["shadow"] and dev["environment"] == "Development"
    assert outside == []


def test_lab_liveness_check_is_local_and_fast():
    import time as _t
    src = L.LiveSource(pause=0)
    t0 = _t.time()
    assert src.lab_running("127.0.0.1:1") is False          # nothing listens on port 1
    assert _t.time() - t0 < 2


def test_monitor_refuses_fast_intervals_for_real_targets(monkeypatch, capsys, tmp_path):
    from trace_easm import __main__ as M, store
    monkeypatch.setattr(store, "DB", tmp_path / "x.db")
    calls = []
    monkeypatch.setattr(M, "run", lambda *a, **k: calls.append(1) or {"scan_id": "live_1", "summary": {"assets": 0}, "changes": [],
                                                                        "baseline_note": None, "mode": "live"})
    monkeypatch.setattr(M.store, "save_scan", lambda *a, **k: None)
    monkeypatch.setattr("sys.argv", ["trace_easm", "monitor", "--domain", "au.bank.in", "--every", "0", "--full-every", "1", "--rounds", "1"])
    M.main()
    out = capsys.readouterr().out
    assert "quick-check interval raised to 5 min" in out and "full-scan interval raised to 30 min" in out and calls == [1]


def test_quick_recheck_uses_previous_assets_only(lab):
    """Quick mode: no certificate search, no look-alike sweep, threat intel carried over; changes still detected."""
    src, log, outside = lab
    full = run(src, Scope.load("scopes/local-lab.yaml"), scan_id="f1", mode="live")
    full["threat_intel"]["leads"] = [{"id": "ti:x", "status": "Lead", "title": "kept lead", "kind": "phishing", "severity": "Low",
                                      "confidence": 0.5, "asset": None, "mentions": [], "sources": []}]
    src2 = L.LiveSource(pause=0, quick_from=full)
    src2.req_pause = 0
    src2.lab_running = lambda t: t.rsplit(":", 1)[1] in {"18081", "18082", "18083"}   # uat went away
    q = run(src2, Scope.load("scopes/local-lab.yaml"), prev=full, scan_id="q1", mode="live")
    assert q["scan_kind"] == "quick" and q["summary"]["scan_kind"] == "quick"
    assert any("quick re-check" in c for c in q["collection"]["certificate_search"])
    assert q["threat_intel"]["leads"][0]["title"] == "kept lead"
    assert "uat.trace-lab.internal" in {c["target"] for c in q["changes"] if c["type"] == "removed_asset"}
    assert outside == []


def test_monitor_lab_runs_full_then_quick_back_to_back(monkeypatch, capsys, tmp_path):
    from trace_easm import __main__ as M, store
    monkeypatch.setattr(store, "DB", tmp_path / "y.db")
    kinds = []

    def fake_run(source, scope, prev=None, scan_id="", mode="live"):
        kinds.append("quick" if source.quick else "full")
        return {"scan_id": scan_id, "summary": {"assets": 4, "duration_s": 1}, "changes": [], "baseline_note": None,
                "mode": "live", "engine_version": M.ENGINE_VERSION, "seed_domains": scope.seed_domains}
    monkeypatch.setattr(M, "run", fake_run)
    monkeypatch.setattr(M.store, "previous_live", lambda seeds: ({"engine_version": M.ENGINE_VERSION, "assets": []} if kinds else None))
    monkeypatch.setattr(M.store, "save_scan", lambda *a, **k: None)
    monkeypatch.setattr("sys.argv", ["trace_easm", "monitor", "--live", "scopes/local-lab.yaml", "--every", "0", "--full-every", "60", "--rounds", "3"])
    M.main()
    assert kinds == ["full", "quick", "quick"]                       # back-to-back is allowed for the team's own lab


def test_lab_names_never_reach_public_dns_even_when_a_host_disappears(lab):
    src, log, outside = lab                      # the fixture makes any public DNS lookup fail loudly
    first = run(src, Scope.load("scopes/local-lab.yaml"), scan_id="a1", mode="live")
    src.running.discard("18084")                 # uat container stopped
    second = run(src, Scope.load("scopes/local-lab.yaml"), prev=first, scan_id="a2", mode="live")
    assert "uat.trace-lab.internal" in {c["target"] for c in second["changes"] if c["type"] == "removed_asset"}
    assert not second["collection"]["dns_unconfirmed"]


def test_quick_check_of_unchanged_target_reports_nothing_and_sends_no_page_requests(lab):
    src, log, outside = lab
    full = run(src, Scope.load("scopes/local-lab.yaml"), scan_id="f", mode="live")
    n_before = len(log)
    q_src = L.LiveSource(pause=0, quick_from=full)
    q_src.req_pause = 0
    q_src.lab_running = src.lab_running
    q = run(q_src, Scope.load("scopes/local-lab.yaml"), prev=full, scan_id="q", mode="live")
    assert len(log) == n_before                                  # DNS only: not one web request
    assert q["changes"] == []                                    # nothing changed, nothing reported
    key = lambda r: (sorted((a["host"], a["environment"], (a.get("prod_twin") or {}).get("twin_of")) for a in r["assets"]),
                     sorted((c["cve"], c["host"], c["verdict"]) for c in r["cves"]),
                     sorted((t["host"], t["product"], t["version"]) for t in r["technologies"]),
                     r["summary"]["attack_paths"])
    assert key(q) == key(full)


def test_reserved_domain_scan_sends_no_certificate_or_keyword_queries(monkeypatch):
    sent = []
    monkeypatch.setattr("httpx.get", lambda *a, **k: sent.append((a, k)) or (_ for _ in ()).throw(AssertionError("network")))
    src = L.LiveSource(pause=0)
    src.ct_backoff = 0
    run(src, Scope.quick("demo-bank.internal"), scan_id="r", mode="live")
    assert sent == []


def test_own_lab_shows_apis_third_parties_and_threat_intel(lab):
    src, log, outside = lab
    r = run(src, Scope.load("scopes/local-lab.yaml"), scan_id="lab", mode="live")
    apis = {a["endpoint"].split("://")[1]: a for a in r["apis"]}
    # documented in openapi.json, with the spec-wide bearer auth
    for p in ("/api/v1/accounts", "/api/v1/transfers"):
        a = apis["portal.trace-lab.internal" + p]
        assert a["documented"] and not a["shadow"] and a["auth"] == "Bearer token"
    # called by the portal's own app.js but missing from the spec: shadow APIs
    for p in ("/api/v1/beneficiaries/export", "/api/v0/statement"):
        a = apis["portal.trace-lab.internal" + p]
        assert a["shadow"] and a["sources"] == ["javascript_bundle"]
    g = apis["uat.trace-lab.internal/graphql"]
    assert g["shadow"] and g["risk"] == "High" and g["auth"].startswith("None")
    assert any(e["type"] == "graphql_introspection" and e["host"].startswith("uat.") for e in r["exposures"])
    v = {x["name"]: x for x in r["third_parties"]}
    assert v["jsDelivr"]["unpinned_scripts"] and v["Google Tag Manager"]["unpinned_scripts"]
    assert not v["ChatBubble"]["unpinned_scripts"]                 # this one carries an integrity hash
    ti = r["threat_intel"]
    st = {l["status"] for l in ti["leads"]}
    assert "Corroborated" in st and "Not ours" in st and "Needs review" in st
    assert any("Own-lab feed (synthetic)" == c["source"] for c in ti["coverage"])
    kinds = {e["kind"] for e in r["attack_graph"]["edges"]}
    assert {"leaked_credential", "leaked_secret", "loads_script_from", "vendor_compromise"} <= kinds
    # still only the lab containers; the outside vendor scripts are read from the HTML, never fetched
    assert {u.split("/")[2] for u, _ in log} <= {"127.0.0.1:18081", "127.0.0.1:18082", "127.0.0.1:18083", "127.0.0.1:18084"}
    assert not any("jsdelivr" in u or "googletagmanager" in u or "chatbubble" in u for u, _ in log)
    assert outside == []
