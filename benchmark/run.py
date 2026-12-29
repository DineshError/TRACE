"""Measure TRACE against the Acme Lab ground truth.

Run:  python -m benchmark.run
Writes benchmark/results.json, benchmark/RESULTS.md and the attribution
calibration map (intel/calibration_attribution.json).

The lab is small (31 candidate hosts, 17 CVE candidates) and was designed by
the team, so these numbers show the method works end to end. They are not a
claim about accuracy on the open internet.
"""
from __future__ import annotations

import json
import statistics
import time
from pathlib import Path

import numpy as np
from sklearn.isotonic import IsotonicRegression

from trace_easm.collectors.lab import LabSource
from trace_easm.engines import attribution
from trace_easm.engines.discovery import candidate_hosts
from trace_easm.pipeline import run
from trace_easm.scope import Scope

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab" / "acme_lab"
OUT = Path(__file__).resolve().parent


def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * p * r / (p + r) if p + r else 0.0
    return {"precision": round(p, 3), "recall": round(r, 3), "f1": round(f, 3), "tp": tp, "fp": fp, "fn": fn}


def ece(p, y, bins=5):
    p, y = np.asarray(p), np.asarray(y)
    edges = np.linspace(0, 1, bins + 1)
    total = 0.0
    for i in range(bins):
        m = (p >= edges[i]) & ((p < edges[i + 1]) if i < bins - 1 else (p <= 1))
        if m.any():
            total += m.mean() * abs(p[m].mean() - y[m].mean())
    return round(float(total), 4)


def main():
    gt = json.loads((LAB / "ground_truth.json").read_text())
    owned_truth = set(gt["owned_hosts"])

    # ---- one uncalibrated run gives raw attribution scores for every candidate
    scope = Scope.load(LAB / "scope.yaml")
    res_raw = run(LabSource(LAB / "scan_1.json"), scope, scan_id="bench_raw", calibrated=False)
    scope = Scope.load(LAB / "scope.yaml")
    src = LabSource(LAB / "scan_1.json")
    obs = src.collect(scope)
    cands = candidate_hosts(obs, scope)
    for h in res_raw["predictor"]["hits"]:
        got = src.fetch(h, scope)
        obs["dns"][h], obs["http"][h] = got["dns"], got["http"]
        cands[h] = ["predicted"]
    att = attribution.attribute(obs, scope, sorted(cands), calibrated=False)
    hosts = [a["host"] for a in att["hosts"]]
    p_raw = np.array([a["p_raw"] for a in att["hosts"]])
    y = np.array([1 if h in owned_truth else 0 for h in hosts])

    # ---- calibration: leave-one-out isotonic, then fit on all and save
    p_cv = np.zeros_like(p_raw)
    for i in range(len(p_raw)):
        m = np.arange(len(p_raw)) != i
        iso = IsotonicRegression(out_of_bounds="clip", y_min=0.01, y_max=0.99).fit(p_raw[m], y[m])
        p_cv[i] = iso.predict([p_raw[i]])[0]
    iso = IsotonicRegression(out_of_bounds="clip", y_min=0.01, y_max=0.99).fit(p_raw, y)
    grid = np.linspace(0, 1, 101)
    (ROOT / "intel" / "calibration_attribution.json").write_text(json.dumps(
        {"note": "Isotonic map from raw attribution score to calibrated confidence, fitted on Acme Lab ground truth by benchmark/run.py. Refit with analyst feedback in production.",
         "x": grid.round(3).tolist(), "y": iso.predict(grid).round(4).tolist()}))

    # ---- full calibrated runs (scan 1, then scan 2 against it)
    times = []
    for _ in range(5):
        t = time.time()
        r1 = run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="lab_scan_1")
        times.append(time.time() - t)
    r2 = run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"), prev=r1, scan_id="lab_scan_2")

    assets = {a["host"]: a for a in r1["assets"]}
    ct_only = {h for h, s in cands.items() if "predicted" not in s} & owned_truth
    disc = {"owned_hosts_in_truth": len(owned_truth), "found": len(set(assets) & owned_truth),
            "recall": round(len(set(assets) & owned_truth) / len(owned_truth), 3),
            "recall_without_prediction": round(len(ct_only) / len(owned_truth), 3),
            "predictor_queries": len(r1["predictor"]["queried"]), "predictor_hits": r1["predictor"]["hits"],
            "predictor_hit_rate": r1["predictor"]["hit_rate"],
            "hidden_hosts_found": f"{len(set(r1['predictor']['hits']) & set(gt['hidden_hosts']))} of {len(gt['hidden_hosts'])}"}

    pred_own = {h for h in hosts if [a for a in att["hosts"] if a["host"] == h][0]["p_raw"] >= 0.5}
    attr = prf(len(pred_own & owned_truth), len(pred_own - owned_truth), len(owned_truth & set(hosts) - pred_own))
    attr.update({"candidates": len(hosts), "decoys": len(gt["decoys"]),
                 "decoys_rejected": sum(1 for d in gt["decoys"] if d not in pred_own),
                 # Each decoy against the answer key, with the calibrated confidence the scan gave it.
                 "decoy_detail": [{"host": d, "truth": "not ours",
                                   "trace_confidence": next((round(x["confidence"], 3) for x in r1.get("rejected", []) + r1["assets"]
                                                             if x["host"] == d), None),
                                   "verdict": "claimed by mistake" if d in pred_own else
                                   ("rejected after scoring" if any(x["host"] == d for x in r1.get("rejected", [])) else "not claimed (never became a candidate)"),
                                   "flagged_lookalike": d in {l["host"] for l in r1["lookalikes"]}} for d in sorted(gt["decoys"])],
                 "lookalike_flagged": [l["host"] for l in r1["lookalikes"]] == gt["lookalikes"],
                 "shadow_assets_found": sum(1 for a in r1["assets"] if a["shadow"] and a["host"] in owned_truth)})
    calib = {"ece_raw": ece(p_raw, y), "ece_calibrated_loo": ece(p_cv, y), "n": int(len(y)),
             "brier_raw": round(float(np.mean((p_raw - y) ** 2)), 4), "brier_calibrated_loo": round(float(np.mean((p_cv - y) ** 2)), 4),
             "reliability_raw": [[round(float(p_raw[y == k].mean()), 3) if (y == k).any() else None, k] for k in (0, 1)]}

    env_truth = gt["environment"]
    pairs = [(env_truth[h], a["environment"]) for h, a in assets.items() if h in env_truth]
    classes = ["Production", "UAT", "QA", "Development", "Testing", "Sandbox"]
    conf = {t: {p: 0 for p in classes} for t in classes}
    for t, p in pairs:
        conf[t][p] += 1
    envm = {"accuracy": round(sum(t == p for t, p in pairs) / len(pairs), 4), "n": len(pairs), "confusion": conf,
            "errors": [{"host": h, "truth": env_truth[h], "predicted": a["environment"]} for h, a in assets.items()
                       if h in env_truth and env_truth[h] != a["environment"]]}
    twins_pred = {h: a["prod_twin"]["twin_of"] for h, a in assets.items() if a.get("prod_twin")}
    tw_ok = sum(1 for h, t in twins_pred.items() if gt["prod_twins"].get(h) == t)
    twins = prf(tw_ok, len(twins_pred) - tw_ok, len(gt["prod_twins"]) - tw_ok)

    api_found = {a["endpoint"]: a for a in r1["apis"]}
    api_t = gt["apis"]
    api_hit = set(api_found) & set(api_t)
    apim = prf(len(api_hit), len(set(api_found) - set(api_t)), len(set(api_t) - set(api_found)))
    sh_t = {k for k, v in api_t.items() if not v["documented"]}
    sh_p = {k for k, v in api_found.items() if v["shadow"]}
    apim["shadow_api"] = prf(len(sh_t & sh_p), len(sh_p - sh_t), len(sh_t - sh_p))
    apim["type_accuracy"] = round(sum(api_found[k]["type"] == api_t[k]["type"] for k in api_hit) / max(1, len(api_hit)), 3)

    tech_t = [(h, p, v) for h, items in gt["technology"].items() for p, v in items]
    tech_p = {(t["host"], t["product"]): t["version"] for t in r1["technologies"]}
    prod_ok = [k for k in tech_t if (k[0], k[1]) in tech_p]
    ver_ok = [k for k in prod_ok if k[2] is None or tech_p[(k[0], k[1])] == k[2]]
    techm = {"items_in_truth": len(tech_t), "product_recall": round(len(prod_ok) / len(tech_t), 3),
             "product_and_version_accuracy": round(len(ver_ok) / len(tech_t), 3),
             "missed": [f"{p} on {h}" for h, p, v in tech_t if (h, p) not in tech_p]}

    truth_c = gt["cve_applicable"]
    flagged = {c["key"] for c in r1["cves"] if c["verdict"] in ("Applicable", "Likely")}
    naive = set(r1["naive_cve_matches"])
    pos = {k for k, v in truth_c.items() if v}
    keys = set(truth_c) & (naive | flagged)
    eng = prf(len(flagged & pos), len(flagged - pos), len(pos - flagged))
    nai = prf(len(naive & pos), len(naive - pos), len(pos - naive))
    cvem = {"naive_version_matching": nai, "trace_reasoner": eng, "candidates": len(naive),
            "false_positive_reduction": round(1 - eng["fp"] / nai["fp"], 3) if nai["fp"] else None,
            "verdicts": {v: sum(1 for c in r1["cves"] if c["verdict"] == v) for v in ("Applicable", "Likely", "Unknown", "Not applicable")},
            "evaluated_pairs": len(keys),
            "remaining_false_positives": sorted(flagged - pos)}

    # Same lab, but only with the checks a live scan actually sends (no exploit-style requests).
    from trace_easm.collectors.live import SAFE_PROBES

    class LiveLike(LabSource):
        def collect(self, scope):
            obs = super().collect(scope)
            obs["probes"] = {h: {p: v for p, v in d.items() if p in SAFE_PROBES} for h, d in obs.get("probes", {}).items()}
            return obs

        def fetch(self, host, scope):
            out = super().fetch(host, scope)
            if out.get("probes"):
                out["probes"] = {p: v for p, v in out["probes"].items() if p in SAFE_PROBES}
            return out
    rl = run(LiveLike(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="live_like")
    fl = {c["key"] for c in rl["cves"] if c["verdict"] in ("Applicable", "Likely")}
    cvem["live_like_safe_checks_only"] = {**prf(len(fl & pos), len(fl - pos), len(pos - fl)),
        "verdicts": {v: sum(1 for c in rl["cves"] if c["verdict"] == v) for v in ("Applicable", "Likely", "Unknown", "Not applicable")},
        "note": "Recorded exploit-style checks removed: what a live scan can conclude."}

    tp_t, tp_p = set(gt["third_parties"]), {v["name"] for v in r1["third_parties"]}
    thirdm = prf(len(tp_t & tp_p), len(tp_p - tp_t), len(tp_t - tp_p))
    thirdm["takeover_detected"] = sorted(t["host"] for t in r1["takeovers"]) == gt["takeover"]

    ch = r2["changes"]
    exp = gt["changes_scan2"]
    got_hosts = {c["target"] for c in ch if c["type"] == "new_asset"}
    got_tp = {c["target"] for c in ch if c["type"] == "new_third_party"}
    got_ver = {c["target"] for c in ch if c["type"] == "version_change"}
    want = len(exp["new_hosts"]) + len(exp["new_third_parties"]) + len(exp["version_changes"])
    hit = len(got_hosts & set(exp["new_hosts"])) + len(got_tp & set(exp["new_third_parties"])) + len(got_ver & set(exp["version_changes"]))
    monm = {"expected_changes": want, "detected": hit, "recall": round(hit / want, 3), "all_changes_reported": [c["detail"] for c in ch]}

    tit = json.loads((LAB / "intel_truth.json").read_text())
    def ti_eval(res, visible):
        leads = res["threat_intel"]["leads"]
        pred_ours = {m for l in leads if l["p_org"] >= 0.5 for m in l["mentions"] if not m.startswith("scan:")}
        true_ours = {m for m, v in tit["ours"].items() if v and m in visible}
        pr = prf(len(pred_ours & true_ours), len(pred_ours - true_ours), len(true_ours - pred_ours))
        corr = {m for l in leads if l["status"] == "Corroborated" for m in l["mentions"] if not m.startswith("scan:")}
        want = set(tit["corroborated"]) & visible
        return pr, prf(len(corr & want), len(corr - want), len(want - corr)), leads
    feed = json.loads((LAB / "intel_feed.json").read_text())["mentions"]
    vis1 = {m["id"] for m in feed if m["first_seen"] <= r1["observed_at"]}
    vis2 = {m["id"] for m in feed if m["first_seen"] <= r2["observed_at"]}
    t1, c1, leads1 = ti_eval(r1, vis1)
    t2, c2, _ = ti_eval(r2, vis2)
    new_leads = {c["detail"] for c in r2["changes"] if c["type"] == "new_threat_lead"}
    tim = {"mentions_scan_1": len(vis1), "mentions_scan_2": len(vis2),
           "org_matching_scan_1": t1, "org_matching_scan_2": t2, "corroboration_scan_1": c1, "corroboration_scan_2": c2,
           "look_alike_companies_rejected": f"{sum(1 for m, v in tit['ours'].items() if not v and m in vis2 and m not in {x for l in r2['threat_intel']['leads'] if l['p_org'] >= 0.5 for x in l['mentions']})} of {sum(1 for v in tit['ours'].values() if not v)}",
           "new_leads_detected_scan_2": f"{len(new_leads)} of {len(tit['new_in_scan_2'])}",
           "status_counts_scan_2": r2["threat_intel"]["counts"],
           "missed": sorted({m for m, v in tit["ours"].items() if v and m in vis2} - {m for l in r2["threat_intel"]["leads"] if l["p_org"] >= 0.5 for m in l["mentions"]}),
           "note": "Missed items stay visible as 'Needs review' rather than being dropped."}

    plan = r1["plan"]
    riskm = {"crown_jewel_risk_modelled": r1["jewels"][0]["risk"], "attack_paths": r1["summary"]["attack_paths"],
             "plan": [{"effort": s["cumulative_effort"], "risk_removed": s["removed_share"], "fix": s["title"]} for s in plan["steps"]],
             "note": "Modelled, illustrative probabilities used to rank fixes, not a forecast."}
    perf = {"pipeline_seconds_median": round(statistics.median(times), 3), "runs": len(times),
            "stage_seconds": r1["timings"], "hosts_processed": len(hosts)}

    results = {"dataset": "Acme Lab (fictional organisation, reserved .example domain), 2 recorded scans",
               "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
               "discovery": disc, "attribution": attr, "calibration": calib, "environment": envm, "prod_twins": twins,
               "apis": apim, "technology": techm, "cve": cvem, "third_parties": thirdm, "threat_intel": tim, "monitoring": monm,
               "risk": riskm, "performance": perf,
               "caveat": "Small lab built by the team. Shows the method end to end; not an accuracy claim for the open internet."}
    # Held-out lab: evaluated with the calibration just fitted on Acme only (Birch is never used to fit anything).
    from benchmark.holdout import evaluate as holdout_evaluate
    results["holdout"] = holdout_evaluate()
    (OUT / "results.json").write_text(json.dumps(results, indent=2))
    md = ["# TRACE benchmark (Acme Lab)", "", results["caveat"], "",
          "| Area | Metric | Result |", "|---|---|---|",
          f"| Discovery | Owned hosts found | {disc['found']}/{disc['owned_hosts_in_truth']} ({disc['recall']:.0%}); {disc['recall_without_prediction']:.0%} without the predictor |",
          f"| Discovery | Subdomain predictor | {len(disc['predictor_hits'])} hidden hosts found from {disc['predictor_queries']} DNS queries |",
          f"| Attribution | Precision / recall / F1 | {attr['precision']:.2f} / {attr['recall']:.2f} / {attr['f1']:.2f} over {attr['candidates']} candidates |",
          f"| Attribution | Decoys rejected | {attr['decoys_rejected']}/{attr['decoys']}; look-alike flagged: {attr['lookalike_flagged']} |",
          f"| Calibration | ECE raw -> calibrated (LOO) | {calib['ece_raw']} -> {calib['ece_calibrated_loo']} (n={calib['n']}) |",
          f"| Environment | Accuracy | {envm['accuracy']:.0%} ({envm['n']} hosts) |",
          f"| Prod Twins | Precision / recall | {twins['precision']:.2f} / {twins['recall']:.2f} |",
          f"| APIs | Recall / shadow API F1 | {apim['recall']:.2f} / {apim['shadow_api']['f1']:.2f} |",
          f"| Technology | Product+version accuracy | {techm['product_and_version_accuracy']:.0%} of {techm['items_in_truth']} |",
          f"| CVE mapping | Precision naive -> TRACE | {nai['precision']:.2f} -> {eng['precision']:.2f} (recall {eng['recall']:.2f}) |",
          f"| CVE mapping | False positives removed | {cvem['false_positive_reduction']:.0%} ({nai['fp']} -> {eng['fp']}) |",
          f"| CVE mapping | Same, safe live checks only | precision {cvem['live_like_safe_checks_only']['precision']:.2f}, recall {cvem['live_like_safe_checks_only']['recall']:.2f}, false positives {cvem['live_like_safe_checks_only']['fp']} (no exploit-style requests) |",
          f"| Third parties | Precision / recall | {thirdm['precision']:.2f} / {thirdm['recall']:.2f}; takeover found: {thirdm['takeover_detected']} |",
          f"| Threat intel | Org-matching precision / recall | {t2['precision']:.2f} / {t2['recall']:.2f} over {tim['mentions_scan_2']} mentions; look-alike companies rejected {tim['look_alike_companies_rejected']} |",
          f"| Threat intel | Corroboration precision / recall | {c2['precision']:.2f} / {c2['recall']:.2f}; new leads in scan 2: {tim['new_leads_detected_scan_2']} |",
          f"| Monitoring | Planted changes detected | {monm['detected']}/{monm['expected_changes']} |",
          f"| Performance | Full pipeline, median | {perf['pipeline_seconds_median']} s for {perf['hosts_processed']} hosts |"]
    (OUT / "RESULTS.md").write_text("\n".join(md) + "\n")
    print("\n".join(md))


if __name__ == "__main__":
    main()
