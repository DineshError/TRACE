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
