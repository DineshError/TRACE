"""Explainable AI: explanations must be faithful to the decision, not decoration."""
import math
from pathlib import Path

import pytest

from trace_easm.collectors.lab import LabSource
from trace_easm.pipeline import run
from trace_easm.scope import Scope

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


@pytest.fixture(scope="module")
def scan():
    return run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="x1")


def logit(p):
    p = min(max(p, 1e-6), 1 - 1e-6)
    return math.log(p / (1 - p))


def test_ownership_contributions_add_up_to_the_model_score(scan):
    # SHAP's defining property: base + contributions = the model's output (here in log-odds)
    for a in scan["assets"]:
        e = a["explain"]
        total = logit(e["base"]) + sum(v for _, v in e["contributions"])
        assert abs(total - logit(e["model_score"])) < 0.08, a["host"]


def test_every_asset_and_cve_carries_an_explanation(scan):
    for a in scan["assets"]:
        assert a["explain"]["rule"] and a["explain"]["method"]
        assert a["env_explain"]["decided_by"]
        assert 0 <= a["explain"]["final"] <= 1
    for c in scan["cves"]:
        assert c["explain"]["why"] and c["explain"]["would_change"]


def test_what_if_counterfactuals_are_real_reruns(scan):
    """A what-if must report what the full decision really gives, not a guess."""
    found = [a for a in scan["assets"] if a["explain"]["what_if"]]
    assert found
    for a in found:
        for w in a["explain"]["what_if"]:
            assert abs(w["delta"] - (w["confidence"] - a["confidence"])) < 0.002
            assert w["flips"] == ((w["confidence"] >= 0.5) != (a["confidence"] >= 0.5))


def test_name_only_hosts_explain_the_cap():
    from trace_easm.engines import attribution
    from trace_easm.collectors.lab import LabSource as LS
    src = LS(LAB / "scan_1.json")
    scope = Scope.load(LAB / "scope.yaml")
    obs = src.collect(scope)
    hosts = sorted(set(obs["dns"]) | set(obs["http"]))
    res = attribution.attribute(obs, scope, hosts)
    capped = [h for h in res["hosts"] if h["ownership_rule"] == "name_only"]
    assert capped, "the lab has look-alike decoys"
    for h in capped:
        assert "capped at 40%" in h["explain"]["rule"] and h["confidence"] <= 0.4


def test_cve_explanation_matches_the_verdict(scan):
    for c in scan["cves"]:
        if c["verdict"] == "Not applicable":
            assert c["explain"]["why"].startswith("Ruled out")
        if c["verdict"] == "Applicable":
            assert c["fix"] in c["explain"]["would_change"]