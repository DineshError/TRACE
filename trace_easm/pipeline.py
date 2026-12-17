"""One TRACE scan, end to end."""
from __future__ import annotations

import time

from .engines import apis as api_engine
from .engines import attribution, cve, discovery, environment, risk, tech, thirdparty, threatintel
from .engines.diff import diff
from .util import apex_of


def run(source, scope, prev: dict | None = None, scan_id: str = "", mode: str = "lab", calibrated: bool = True) -> dict:
    t0 = time.time()
    timings = {}

    def lap(name):
        nonlocal t0
        timings[name] = round(time.time() - t0, 3)
        t0 = time.time()

    obs = source.collect(scope)
    lap("collect")
    cands = discovery.candidate_hosts(obs, scope)
    att = attribution.attribute(obs, scope, sorted(cands), calibrated=calibrated)
    owned = [a["host"] for a in att["hosts"] if a["confidence"] >= 0.5]
    lap("attribution")
    pred = discovery.predict_subdomains(owned, scope.seed_domains[0], source.resolver())
    for hst in pred["hits"]:
        got = source.fetch(hst, scope)
        if got.get("dns"):
            obs["dns"][hst] = got["dns"]
        if got.get("http"):
            obs["http"][hst] = got["http"]
        obs.setdefault("js", {}).update(got.get("js") or {})
        for sec in ("probes", "ports", "banners"):
            if got.get(sec) is not None:
                obs.setdefault(sec, {})[hst] = got[sec]
        cands[hst] = ["predicted by subdomain model", "dns"]
    if pred["hits"]:
        att = attribution.attribute(obs, scope, sorted(cands), calibrated=calibrated)
    lap("prediction")

    assets = []
    lookalikes = []
    for a in att["hosts"]:
        h = a["host"]
        if a["confidence"] < 0.5:
            f = a["features"]
            if f["favicon_match"] == 1 or f["page_similarity"] > 0.6:
                lookalikes.append({"host": h, "confidence": round(1 - a["confidence"], 3),
                                   "why": "Copies the organisation's favicon or page content but is not attributed",
                                   "evidence": a["evidence"]})
            continue
        env = environment.classify(h, obs["http"].get(h))
        assets.append({"host": h, "apex": apex_of(h), "known": a["known"], "shadow": not a["known"],
                       "confidence": round(a["confidence"], 3), "p_raw": round(a["p_raw"], 3),
                       "sources": cands.get(h, []), "predicted": h in pred["hits"],
                       "reasons": a["reasons"], "against": a["against"], "labelling_votes": a["labelling_votes"],
                       "evidence": a["evidence"], "environment": env["environment"], "env_confidence": env["confidence"],
                       "env_cues": env["cues"], "ip": (obs["dns"].get(h) or {}).get("A", [None])[0] if (obs["dns"].get(h) or {}).get("A") else None,
                       "title": (obs["http"].get(h) or {}).get("title", "")})
    twins = environment.prod_twins(assets, obs["http"])
    for a in assets:
        a["prod_twin"] = twins.get(a["host"])
    lap("environment")

    techs = []
    for a in assets:
        found = tech.detect(a["host"], obs)
        a["technologies"] = [f"{t['name']} {t['version'] or ''}".strip() for t in found]
        for t in found:
            t["evidence"] = [e.to_dict() for e in t["evidence"]]
            techs.append(t)
    lap("technology")
    owned_set = {a["host"] for a in assets}
    env_map = {a["host"]: a["environment"] for a in assets}
    apis = api_engine.inventory(obs, owned_set, env_map)
    lap("apis")
    cves = cve.reason(techs, obs)
    naive = cve.naive_matches(techs)
    lap("cve")
    third = thirdparty.discover(obs, [a["host"] for a in assets], scope.seed_domains)
    lap("third_parties")
    exps = risk.exposures(assets, apis, third, obs, techs)
    scored = risk.score(exps, cves, assets, scope, obs)
    lap("risk_scoring")
    if hasattr(source, "intel"):
        mentions, coverage = source.intel(scope, assets, lookalikes)
    else:
        mentions, coverage = [], []
    owned_hosts = {a["host"] for a in assets}
    ct_rejected = [a["host"] for a in att["hosts"] if a["host"] not in owned_hosts]
    ti = threatintel.analyse(mentions, scope, assets, lookalikes, obs["observed_at"], ct_candidates=ct_rejected)
    ti["coverage"] = coverage
    ti_edges = threatintel.graph_edges(ti["leads"])
    lap("threat_intel")
    G = risk.attack_graph(scored, assets, third, scope, obs)
    for e in ti_edges:
        G.add_edge(e["src"], e["dst"], key=e["key"], q=e["q"], kind=e["kind"], title=e["title"], status="observed")
    top = risk.paths(G, limit=25)
    fixes = risk.candidate_fixes(G, scored, assets, third, scope.seed_domains)
    fixes += [{"id": "ti:" + e["key"], "title": e["fix_title"], "effort": 1, "edges": [[e["src"], e["dst"], e["key"]]]}
              for e in ti_edges]
    plan = risk.optimise(G, fixes)
    jr = risk.jewel_risk(risk.paths(G, limit=0))
    lap("risk")

    result = {
        "scan_id": scan_id, "mode": mode, "organisation": scope.organisation, "observed_at": obs["observed_at"],
        "seed_domains": scope.seed_domains,
        "assets": sorted(assets, key=lambda a: (a["known"], a["environment"] == "Production", a["host"])),
        "lookalikes": lookalikes, "predictor": pred, "attribution_model": att["model"],
        "technologies": techs, "apis": apis, "cves": cves, "naive_cve_matches": naive,
        "third_parties": third["vendors"], "vendor_links": third["links"], "takeovers": third["takeovers"],
        "exposures": exps, "findings": scored, "threat_intel": ti,
        "attack_graph": {"nodes": [{"id": n, **d} for n, d in G.nodes(data=True)],
                         "edges": [{"src": u, "dst": v, "key": k, **d} for u, v, k, d in G.edges(keys=True, data=True)]},
        "paths": top, "all_paths": risk.paths(G, limit=0), "fixes": fixes, "plan": plan,
        "jewels": [{"id": "jewel:" + j["id"], "name": j["name"], "risk": round(jr.get("jewel:" + j["id"], 0.0), 4)} for j in scope.crown_jewels],
        "audit": scope.audit, "timings": timings,
    }
    result["changes"] = diff(prev, result) if prev else []
    result["summary"] = {
        "assets": len(assets), "shadow_assets": sum(1 for a in assets if a["shadow"]),
        "non_production": sum(1 for a in assets if a["environment"] != "Production"),
        "predicted_hosts": len(pred["hits"]), "apis": len(apis), "shadow_apis": sum(1 for a in apis if a["shadow"]),
        "third_parties": len(third["vendors"]), "technologies": len(techs),
        "cve_candidates": len(cves), "cve_flagged": sum(1 for c in cves if c["verdict"] in ("Applicable", "Likely")),
        "cve_ruled_out": sum(1 for c in cves if c["verdict"] == "Not applicable"),
        "naive_matches": len(naive), "lookalikes": len(lookalikes),
        "intel_leads": sum(1 for l in ti["leads"] if l["status"] in ("Corroborated", "Lead")),
        "intel_corroborated": ti["counts"]["Corroborated"], "attack_paths": len(risk.paths(G, limit=0)),
        "jewel_risk": round(max(jr.values()) if jr else 0.0, 4), "changes": len(result["changes"]),
        "duration_s": round(sum(timings.values()), 2),
    }
    return result
