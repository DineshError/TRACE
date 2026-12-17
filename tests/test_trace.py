import json
from pathlib import Path

import pytest

from trace_easm.collectors.lab import LabSource
from trace_easm.engines import cve, environment
from trace_easm.pipeline import run
from trace_easm.scope import OutOfScope, Scope
from trace_easm.util import in_range, vcmp

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


@pytest.fixture(scope="module")
def scan1():
    return run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="t1")


def test_scope_guard_blocks_out_of_scope_hosts():
    s = Scope.load(LAB / "scope.yaml")
    s.verify_ownership(["trace-verify=acme-7f3a91"])
    s.check_active("probe", "uat-api.acme-lab.example")
    with pytest.raises(OutOfScope):
        s.check_active("probe", "www.acme-labs.example")
    assert s.audit[-1]["allowed"] is False


def test_scope_guard_needs_ownership_proof():
    s = Scope.load(LAB / "scope.yaml")
    s.verify_ownership(["v=spf1 -all"])
    with pytest.raises(OutOfScope):
        s.check_active("probe", "uat-api.acme-lab.example")


def test_version_compare():
    assert vcmp("2.4.49", "2.4.51") < 0
    assert vcmp("8.9p1", "9.3p1") < 0
    assert in_range("2.4.50", "2.4.49", "2.4.50")
    assert not in_range("1.20.1", "0.6.18", "1.20.0")


def test_decoys_are_not_attributed(scan1):
    hosts = {a["host"] for a in scan1["assets"]}
    assert "www.acme-labs.example" not in hosts
    assert "portal.acme-lab-login.example" in {l["host"] for l in scan1["lookalikes"]}


def test_predictor_finds_hidden_hosts(scan1):
    assert {"qa-portal.acme-lab.example", "staging-api.acme-lab.example"} <= set(scan1["predictor"]["hits"])


def test_shadow_assets_and_environment(scan1):
    a = {x["host"]: x for x in scan1["assets"]}
    assert a["uat-api.acme-lab.example"]["shadow"] and a["uat-api.acme-lab.example"]["environment"] == "UAT"
    assert a["developers.acme-lab.example"]["environment"] == "Production"  # "developers" is not "dev"


def test_cve_verdicts(scan1):
    v = {c["key"]: c["verdict"] for c in scan1["cves"]}
    assert v["CVE-2021-41773@uat-api.acme-lab.example"] == "Applicable"
    assert v["CVE-2020-1938@staging-shop.acme-lab.example"] == "Not applicable"     # AJP port closed
    assert v["CVE-2022-22965@test-api.acme-lab.example"] == "Not applicable"        # executable jar, not WAR
    assert v["CVE-2023-38408@sandbox.acme-lab.example"] == "Not applicable"         # Ubuntu backport
    assert v["CVE-2021-23017@www.acme-lab.example"] == "Not applicable"             # Ubuntu backport
    assert v["CVE-2022-21661@www.acme-legacy.example"] == "Likely"                  # plugin unknown


def test_every_finding_has_evidence(scan1):
    for a in scan1["assets"]:
        assert a["evidence"], a["host"]
    for c in scan1["cves"]:
        assert all(p["evidence"] for p in c["preconditions"])
    for t in scan1["technologies"]:
        assert t["evidence"] and 0 < t["confidence"] <= 1


def test_optimiser_reduces_risk(scan1):
    steps = scan1["plan"]["steps"]
    assert steps and steps[-1]["removed_share"] > 0.5
    assert all(b["removed_share"] >= a["removed_share"] for a, b in zip(steps, steps[1:]))


def test_change_detection(scan1):
    r2 = run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"), prev=scan1, scan_id="t2")
    kinds = {(c["type"], c["target"]) for c in r2["changes"]}
    assert ("new_asset", "uat2.acme-lab.example") in kinds
    assert ("new_third_party", "ChatBubble") in kinds


def test_api_endpoints(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACE_DB", str(tmp_path / "t.db"))
    import importlib
    from trace_easm import store
    importlib.reload(store)
    from trace_easm import api
    importlib.reload(api)
    from fastapi.testclient import TestClient
    with TestClient(api.app) as c:
        assert c.get("/api/health").json()["status"] == "ok"
        r = c.post("/api/simulate/compromise", json={"vendor": "polyfill-cdn"}).json()
        assert "portal.acme-lab.example" in r["assets"]
        assert c.post("/api/scans", json={"mode": "live"}).status_code == 403


def test_public_test_site_authorisation():
    s = Scope.load(Path(__file__).resolve().parents[1] / "scopes" / "vulnweb.yaml")
    assert s.verify_ownership([])
    assert s.allow_active("probe", "testphp.vulnweb.com")
    assert not s.allow_active("probe", "www.example.com")


def test_live_headers_and_end_of_life():
    from trace_easm.engines.risk import exposures
    from trace_easm.engines.tech import detect
    obs = {"observed_at": "t", "js": {}, "dns": {}, "probes": {},
           "http": {"h": {"headers": {"server": "Microsoft-IIS/8.5", "x-powered-by": "PHP/5.6.40"}, "html": ""}}}
    techs = detect("h", obs)
    for t in techs:
        t["evidence"] = [e.to_dict() for e in t["evidence"]]
    assert {(t["product"], t["version"]) for t in techs} == {("iis", "8.5"), ("php", "5.6.40")}
    eol = [e for e in exposures([], [], {"takeovers": []}, obs, techs) if e["type"] == "end_of_life"]
    assert len(eol) == 2


def test_quick_scope_from_domain():
    from trace_easm.scope import Scope
    s = Scope.quick("https://testphp.vulnweb.com/login.php")
    assert s.seed_domains == ["vulnweb.com"] and "testphp.vulnweb.com" in s.inventory
    assert not s.active_enabled and not s.verify_ownership([])
    s = Scope.quick("testphp.vulnweb.com", public_test_site="https://docs.invicti.com/appsec/authorized-target-scanning-policy")
    assert s.verify_ownership([]) and s.allow_active("http_get", "testphp.vulnweb.com")
    assert not s.allow_active("http_get", "example.org")
    assert Scope.quick("shop.example.co.in").seed_domains == ["example.co.in"]
    assert "authorisation" in s.to_yaml()


def test_quick_scope_runs_through_pipeline():
    from trace_easm.scope import Scope
    from trace_easm.collectors.lab import LabSource
    from trace_easm.pipeline import run
    res = run(LabSource(LAB / "scan_1.json"), Scope.quick("acme-lab.example"), scan_id="q", mode="lab")
    assert res["summary"] and res["jewels"][0]["id"] == "jewel:main_data"


def test_reset_keeps_live_scans(tmp_path, monkeypatch):
    from trace_easm import store
    monkeypatch.setattr(store, "DB", tmp_path / "t.db")
    base = {"summary": {}, "seed_domains": ["vulnweb.com"]}
    store.save_scan({**base, "scan_id": "lab_scan_1", "mode": "lab", "seed_domains": ["acme-lab.example"]})
    store.save_scan({**base, "scan_id": store.next_live_id(), "mode": "live"})
    store.clear()
    assert [s["id"] for s in store.list_scans()] == ["live_1"]
    assert store.next_live_id() == "live_2"
    assert store.previous_live(["vulnweb.com"])["scan_id"] == "live_1"
    assert store.previous_live(["acme-lab.example"]) is None


def test_indian_bank_domains_stay_in_their_own_scope():
    from trace_easm.scope import Scope
    from trace_easm.util import apex_of
    assert apex_of("www.au.bank.in") == "au.bank.in"
    s = Scope.quick("https://www.au.bank.in,aubank.in")
    assert s.seed_domains == ["au.bank.in", "aubank.in"]
    s = Scope.quick("au.bank.in", authorised_by="test")
    assert s.verify_ownership([]) and s.allow_active("http_get", "netbanking.au.bank.in")
    assert not s.allow_active("http_get", "sbi.bank.in")


def test_threat_intel_lab():
    r1 = run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="t1")
    r2 = run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"), prev=r1, scan_id="t2")
    leads = {tuple(l["mentions"]): l for l in r2["threat_intel"]["leads"]}
    assert leads[("m01", "m02")]["status"] == "Corroborated"          # two independent sources
    assert leads[("m13",)]["status"] == "Lead"                         # one source stays a lead
    assert leads[("m03",)]["status"] == "Not ours"                     # acme-labs is another company
    assert leads[("m11",)]["status"] == "Not ours"
    assert leads[("m12",)]["p_org"] >= 0.5                             # phishing domain imitating the brand
    assert any(c["type"] == "new_threat_lead" for c in r2["changes"])
    # corroborated leaked credential becomes an entry point with its own fix
    assert any(e["kind"] == "leaked_credential" for e in r1["attack_graph"]["edges"])
    assert any(f["id"].startswith("ti:") for f in r1["fixes"])


def test_threat_intel_never_keeps_secrets():
    from trace_easm.engines.threatintel import sanitise, mask_email
    from trace_easm.collectors.intel_live import find_secrets
    m = sanitise({"id": "x", "password": "hunter2", "secret": {"kind": "AWS", "masked": "AKIA••••", "value": "AKIAXXXX"}})
    assert "password" not in m and m["secret"] == {"kind": "AWS", "masked": "AKIA••••"}
    assert mask_email("j.mehta@acme-lab.example").startswith("j•")
    fake_key = "AKIA" + "ABCDEFGHIJKLMNOP"   # built at runtime so no secret-shaped string sits in the repo
    s = find_secrets(f'aws = "{fake_key}"\npassword: changeme')
    assert s == [{"kind": "AWS access key", "masked": "AKIA••••MNOP"}]
    r = run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"))
    assert "mehta@" not in json.dumps(r["threat_intel"])


def test_typosquats_stay_outside_scope():
    from trace_easm.collectors.intel_live import typosquats
    s = Scope.quick("au.bank.in,aubank.in")
    t = typosquats(s)
    assert "aubank.com" in t and "aubank-kyc.in" in t
    assert not any(s.in_apex(d) for d in t)


def test_passive_scan_sends_no_http_and_still_runs():
    """No authorisation -> no page is ever fetched, and the pipeline still completes."""
    s = Scope.quick("acme-lab.example")
    r = run(LabSource(LAB / "scan_1.json"), s, scan_id="passive")
    assert r["assets"] and not s.ownership_verified
    assert not any(a["allowed"] for a in s.audit if a["action"].startswith("replay_home_page"))


def test_http_never_leaves_authorised_domains():
    s = Scope.quick("au.bank.in", authorised_by="HackerEarth email")
    s.verify_ownership([])
    assert s.allow_http("home_page", "www.au.bank.in")
    assert not s.allow_http("home_page", "secure.payu.in")          # payment gateway
    assert not s.allow_http("home_page", "aubank-kyc.in")           # look-alike site
    assert not Scope.quick("au.bank.in").allow_http("home_page", "www.au.bank.in")  # no authorisation


def test_redirects_off_scope_are_not_followed():
    import httpx
    from trace_easm.collectors.live import LiveSource
    seen = []

    def handler(req):
        seen.append(str(req.url))
        if req.url.host == "www.au.bank.in":
            return httpx.Response(302, headers={"location": "https://secure.payu.in/pay"})
        return httpx.Response(200, text="third party")
    src = LiveSource(pause=0, max_requests=5)
    src.req_pause = 0
    src._client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    s = Scope.quick("au.bank.in", authorised_by="x")
    r = src._get("https://www.au.bank.in/", s)
    assert r.status_code == 302 and seen == ["https://www.au.bank.in/"]
    for _ in range(4):
        src._get("https://www.au.bank.in/", s)
    with pytest.raises(RuntimeError):
        src._get("https://www.au.bank.in/", s)                   # request cap


def test_external_llm_off_by_default(monkeypatch):
    """No AI call may leave the machine unless explicitly allowed. A recording
    stand-in replaces the anthropic library, so the test is real whether or not
    the library is installed, and nothing is ever sent."""
    import sys
    import types
    from trace_easm.engines import llm
    calls = []
    fake = types.ModuleType("anthropic")
    fake.Anthropic = lambda *a, **k: calls.append("direct") or (_ for _ in ()).throw(AssertionError("direct AI call"))
    fake.AnthropicBedrock = lambda *a, **k: calls.append("bedrock") or (_ for _ in ()).throw(AssertionError("bedrock call"))
    monkeypatch.setitem(sys.modules, "anthropic", fake)
    monkeypatch.setenv("ANTHROPIC_API_KEY", "dummy")
    for k in ("TRACE_ALLOW_EXTERNAL_LLM", "TRACE_LLM_PROVIDER", "TRACE_LLM_MODEL"):
        monkeypatch.delenv(k, raising=False)
    assert llm.extract_preconditions("CVE-0", "x", "text") is None      # key set, but not allowed
    monkeypatch.setenv("TRACE_LLM_PROVIDER", "bedrock")
    assert llm.extract_preconditions("CVE-0", "x", "text") is None      # Bedrock without a model id
    assert calls == []


def test_saas_approvals_are_exact_and_reasoned():
    with pytest.raises(ValueError):
        Scope.quick("au.bank.in", approve_hosts=["aubank.zendesk.com"])                      # no written approval
    for bad in ("*.zendesk.com", "zendesk.com", "https://aubank.zendesk.com/x"):
        with pytest.raises(ValueError):
            Scope.quick("au.bank.in", authorised_by="email", approve_hosts=[bad])
    with pytest.raises(ValueError):
        Scope.validate_approved([{"host": "aubank.zendesk.com", "reason": " "}])
    s = Scope.quick("au.bank.in", authorised_by="HackerEarth email 2026-12-18", approve_hosts=["AUBank.Zendesk.com"])
    s.verify_ownership([])
    assert s.allow_http("home_page", "aubank.zendesk.com")                # the approved host
    assert not s.allow_http("home_page", "otherbank.zendesk.com")         # another customer of the same vendor
    assert not s.allow_http("home_page", "zendesk.com")
    assert s.allow_active("safe_probes", "aubank.zendesk.com")
    ok = [a for a in s.audit if a["target"] == "aubank.zendesk.com" and a["allowed"]]
    assert "HackerEarth email 2026-12-18" in ok[0]["reason"]
    assert "aubank.zendesk.com" in s.inventory
    assert "aubank.zendesk.com" not in s.crown_jewels[0]["serves_via"]
    # round trip through the saved scope file
    import yaml, tempfile, os
    f = tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False)
    f.write(s.to_yaml()); f.close()
    assert Scope.load(f.name).approved_hosts == s.approved_hosts
    os.unlink(f.name)


def test_redirect_to_approved_host_only():
    import httpx
    from trace_easm.collectors.live import LiveSource
    seen = []

    def handler(req):
        seen.append(req.url.host)
        if req.url.path == "/a":
            return httpx.Response(302, headers={"location": "https://aubank.zendesk.com/hc"})
        if req.url.path == "/b":
            return httpx.Response(302, headers={"location": "https://otherbank.zendesk.com/hc"})
        return httpx.Response(200, text="ok")
    src = LiveSource(pause=0, max_requests=10)
    src.req_pause = 0
    src._client = httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    s = Scope.quick("au.bank.in", authorised_by="x", approve_hosts=["aubank.zendesk.com"])
    assert src._get("https://www.au.bank.in/a", s).status_code == 200
    assert src._get("https://www.au.bank.in/b", s).status_code == 302
    assert "otherbank.zendesk.com" not in seen and "aubank.zendesk.com" in seen


def test_approved_saas_is_not_a_lookalike():
    from trace_easm.engines.threatintel import imitates
    from trace_easm.collectors.intel_live import typosquats
    s = Scope.quick("au.bank.in", authorised_by="x", approve_hosts=["aubank.zendesk.com"])
    assert not imitates("aubank.zendesk.com", s)
    assert imitates("aubank-kyc.in", s)
    assert "aubank.zendesk.com" not in typosquats(s)


def test_certificate_keywords_are_specific():
    assert Scope.quick("au.bank.in,aubank.in").keywords == ["aubank"]
    assert Scope.quick("testphp.vulnweb.com").keywords == ["vulnweb"]
    assert Scope.quick("ab.com").keywords == []                # too short: exact-domain search only


def test_keep_latest_removes_only_older_live_scans(tmp_path, monkeypatch):
    import time as _t
    from trace_easm import store
    monkeypatch.setattr(store, "DB", tmp_path / "t.db")
    base = {"summary": {}}
    store.save_scan({**base, "scan_id": "lab_scan_1", "mode": "lab"}, label="Acme Lab replay, scan 1")
    for i, label in enumerate(["Live scan of a.example", "Live scan of b.example", "Live scan of a.example", "Live scan of a.example"], 1):
        store.save_scan({**base, "scan_id": f"live_{i}", "mode": "live"}, label=label)
        _t.sleep(1.05)
    res = store.prune_keep_latest()
    assert sorted(res["removed"]) == ["live_1", "live_3"]
    assert [s["id"] for s in store.list_scans()] == ["lab_scan_1", "live_2", "live_4"]


def test_delete_specific_scans(tmp_path, monkeypatch):
    from trace_easm import store
    monkeypatch.setattr(store, "DB", tmp_path / "t.db")
    for i in (1, 2):
        store.save_scan({"summary": {}, "scan_id": f"live_{i}", "mode": "live"}, label="x")
    assert store.delete_scans(["live_1", "nope"]) == ["live_1"]
    assert [s["id"] for s in store.list_scans()] == ["live_2"]


def test_live_badge_follows_the_monitor(tmp_path, monkeypatch):
    import time as _t
    from fastapi.testclient import TestClient
    from trace_easm import store, api
    monkeypatch.setattr(store, "DB", tmp_path / "t.db")
    for i in (1, 2):
        store.save_scan({"summary": {}, "scan_id": f"live_{i}", "mode": "live"}, label="Live scan of x.example")
        _t.sleep(1.05)
    store.save_scan({"summary": {}, "scan_id": "live_3", "mode": "live"}, label="Live scan of y.example")
    c = TestClient(api.app)
    flags = lambda: {s["id"]: s.get("monitoring") for s in c.get("/api/scans").json()}
    assert not any(flags().values())                                   # nothing monitored
    store.monitor_heartbeat("Live scan of x.example", 2, "waiting", _t.time() + 90)
    f = flags()
    assert f["live_2"] and f["live_2"]["state"] == "waiting" and 80 <= f["live_2"]["next_in_s"] <= 90
    assert f["live_1"] is None and f["live_3"] is None                 # only the newest scan of the monitored target
    with store._conn() as db:                                          # a monitor that crashed stops reporting
        db.execute("UPDATE monitors SET seen_at=?", (_t.time() - 200,))
    assert not any(flags().values())
    store.monitor_heartbeat("Live scan of x.example", 2, "scanning", None)
    store.monitor_stop("Live scan of x.example")                       # Ctrl+C
    assert not any(flags().values())