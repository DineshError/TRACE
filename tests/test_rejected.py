"""Rejected candidates are kept with reasons that read correctly, and every decoy is accounted for."""
import json
from pathlib import Path

from trace_easm.collectors.lab import LabSource
from trace_easm.engines.attribution import LABELS
from trace_easm.pipeline import run
from trace_easm.scope import Scope

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


def test_every_acme_decoy_is_rejected_with_readable_reasons():
    r = run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="t")
    gt = json.loads((LAB / "ground_truth.json").read_text())
    rej = {x["host"]: x for x in r["rejected"]}
    assert set(gt["decoys"]) <= set(rej)
    assert not set(gt["decoys"]) & {a["host"] for a in r["assets"]}
    positives = set(LABELS.values())
    for d in gt["decoys"]:
        x = rej[d]
        assert x["confidence"] < 0.5 and x["against"] and x["explain"]["contributions"]
        # a reason against ownership never reads like a match
        assert not any(reason in positives for reason, _ in x["against"]), x["against"]
    assert rej["portal.acme-lab-login.example"]["lookalike"] is True
    assert r["summary"]["rejected_candidates"] == len(r["rejected"])
