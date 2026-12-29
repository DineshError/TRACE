"""Attack-path graph: every step states its conditions, their status, what it gives and its technique."""
from pathlib import Path

import pytest

from trace_easm.collectors.lab import LabSource
from trace_easm.pipeline import run
from trace_easm.scope import Scope

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


@pytest.fixture(scope="module")
def r2():
    s1 = run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="a1")
    return run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"), prev=s1, scan_id="a2")


def edges(r):
    return {(e["src"], e["dst"], e["key"]): e for e in r["attack_graph"]["edges"]}


def test_every_edge_has_conditions_and_what_it_gives(r2):
    for e in r2["attack_graph"]["edges"]:
        assert e["pre"] and e["gains"], e["key"]
        assert all(c["status"] in ("verified", "inferred", "unknown", "assumed", "not met") for c in e["pre"])


def test_paths_summarise_their_conditions(r2):
    for p in r2["paths"]:
        c = p["conditions"]
        assert c["label"] and sum(c[k] for k in ("verified", "inferred", "unknown", "assumed")) >= len(p["edges"])


def test_code_execution_is_not_claimed_when_its_condition_is_unknown(r2):
    g = [e["gains"] for e in r2["attack_graph"]["edges"] if e["key"].startswith("CVE-2021-4") and "uat-api" in e["dst"]]
    assert g and all(x.startswith("Read files") and "code execution only if" in x for x in g)


def test_vendor_breach_is_an_assumption_and_cookie_scope_is_unknown(r2):
    E = edges(r2)
    vc = [e for e in E.values() if e["kind"] == "vendor_compromise"]
    assert vc and all(e["pre"][0]["status"] == "assumed" and e["technique"].startswith("T1195") for e in vc)
    ck = [e for e in E.values() if e["kind"] == "shares_cookie_scope"]
    assert ck and all(any(c["status"] == "unknown" and "cookies" in c["text"] for c in e["pre"]) for e in ck)
    assert all(e["technique"].startswith("T1539") for e in ck)


def test_takeover_step_is_verified_only_when_claimable(r2):
    tk = [e for e in r2["attack_graph"]["edges"] if e["key"].startswith("takeover@")]
    assert tk and all(any(c["text"].startswith("The dangling name can be claimed") and c["status"] == "verified" for c in e["pre"]) for e in tk)


def test_each_step_has_precondition_action_postcondition(r2):
    for e in r2["attack_graph"]["edges"]:
        assert e["position"] and e["action"] and e["post"], e["key"]
        if e["src"] == "internet":
            assert e["position"].startswith("Unauthenticated attacker on the internet")
    tk = [e for e in r2["attack_graph"]["edges"] if e["key"].startswith("takeover@")][0]
    assert tk["action"].startswith("Claim the unused name") and "no access to bank servers" in tk["post"]"""Attack-path graph: every step states its conditions, their status, what it gives and its technique."""
from pathlib import Path

import pytest

from trace_easm.collectors.lab import LabSource
from trace_easm.pipeline import run
from trace_easm.scope import Scope

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


@pytest.fixture(scope="module")
def r2():
    s1 = run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="a1")
    return run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"), prev=s1, scan_id="a2")


def edges(r):
    return {(e["src"], e["dst"], e["key"]): e for e in r["attack_graph"]["edges"]}


def test_every_edge_has_conditions_and_what_it_gives(r2):
    for e in r2["attack_graph"]["edges"]:
        assert e["pre"] and e["gains"], e["key"]
        assert all(c["status"] in ("verified", "inferred", "unknown", "assumed", "not met") for c in e["pre"])


def test_paths_summarise_their_conditions(r2):
    for p in r2["paths"]:
        c = p["conditions"]
        assert c["label"] and sum(c[k] for k in ("verified", "inferred", "unknown", "assumed")) >= len(p["edges"])


def test_code_execution_is_not_claimed_when_its_condition_is_unknown(r2):
    g = [e["gains"] for e in r2["attack_graph"]["edges"] if e["key"].startswith("CVE-2021-4") and "uat-api" in e["dst"]]
    assert g and all(x.startswith("Read files") and "code execution only if" in x for x in g)


def test_vendor_breach_is_an_assumption_and_cookie_scope_is_unknown(r2):
    E = edges(r2)
    vc = [e for e in E.values() if e["kind"] == "vendor_compromise"]
    assert vc and all(e["pre"][0]["status"] == "assumed" and e["technique"].startswith("T1195") for e in vc)
    ck = [e for e in E.values() if e["kind"] == "shares_cookie_scope"]
    assert ck and all(any(c["status"] == "unknown" and "cookies" in c["text"] for c in e["pre"]) for e in ck)
    assert all(e["technique"].startswith("T1539") for e in ck)


def test_takeover_step_is_verified_only_when_claimable(r2):
    tk = [e for e in r2["attack_graph"]["edges"] if e["key"].startswith("takeover@")]
    assert tk and all(any(c["text"].startswith("The dangling name can be claimed") and c["status"] == "verified" for c in e["pre"]) for e in tk)


def test_each_step_has_precondition_action_postcondition(r2):
    for e in r2["attack_graph"]["edges"]:
        assert e["position"] and e["action"] and e["post"], e["key"]
        if e["src"] == "internet":
            assert e["position"].startswith("Unauthenticated attacker on the internet")
    tk = [e for e in r2["attack_graph"]["edges"] if e["key"].startswith("takeover@")][0]
    assert tk["action"].startswith("Claim the unused name") and "no access to bank servers" in tk["post"]