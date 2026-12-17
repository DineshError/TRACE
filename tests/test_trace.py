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
    s = find_secrets('aws = "AKIAABCDEFGHIJKLMNOP"\npassword: changeme')
    assert s == [{"kind": "AWS access key", "masked": "AKIA••••MNOP"}]
    r = run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"))
    assert "mehta@" not in json.dumps(r["threat_intel"])


def test_typosquats_stay_outside_scope():
    from trace_easm.collectors.intel_live import typosquats
    s = Scope.quick("au.bank.in,aubank.in")
    t = typosquats(s)
    assert "aubank.com" in t and "aubank-kyc.in" in t
    assert not any(s.in_apex(d) for d in t)