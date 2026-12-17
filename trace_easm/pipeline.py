"""One TRACE scan, end to end."""
from __future__ import annotations

import time

from .engines import apis as api_engine
from .engines import attribution, cve, discovery, environment, risk, tech, thirdparty, threatintel
from .engines.diff import diff
from .util import apex_of, is_internal_ip


# Bump when discovery or scoring rules change, so change detection never compares
# results produced under different rules.
ENGINE_VERSION = "2026.12.17-3"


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
    resolver = source.resolver()
    pred = discovery.predict_subdomains(owned, scope.seed_domains[0], resolver)
    for extra in scope.seed_domains[1:]:   # every seed domain, not just the first
        more = discovery.predict_subdomains(owned, extra, resolver)
        pred["queried"] += more["queried"]
        pred["hits"] += more["hits"]
    # Fallback when certificate logs gave little, and continuous monitoring:
    # assets seen in the previous scan are always re-checked, so an asset is only
    # reported as removed when it has really gone.
    words = discovery.wordlist_sweep(scope.seed_domains, set(cands), resolver)
    recheck = [a["host"] for a in (prev or {}).get("assets", [])
               if a["host"] not in cands and (scope.in_scope(a["host"]) or a["host"] in scope.inventory)]
    found_extra = {h: ["common name (DNS)", "dns"] for h in words["hits"]}
    for h in recheck:
        if resolver(h):
            found_extra[h] = ["seen in previous scan", "dns"]
    for hst in list(pred["hits"]) + [h for h in found_extra if h not in pred["hits"]]:
        got = source.fetch(hst, scope)
        if got.get("dns"):
            obs["dns"][hst] = got["dns"]
        if got.get("http"):
            obs["http"][hst] = got["http"]
        obs.setdefault("js", {}).update(got.get("js") or {})
        for sec in ("probes", "ports", "banners"):
            if got.get(sec) is not None:
                obs.setdefault(sec, {})[hst] = got[sec]
        if got.get("unreachable"):
            obs.setdefault("unreachable", {})[hst] = got["unreachable"]
        cands[hst] = found_extra.get(hst, ["predicted by subdomain model", "dns"])
    if pred["hits"] or found_extra:
        att = attribution.attribute(obs, scope, sorted(cands), calibrated=calibrated)
    lap("prediction")

    assets = []
    lookalikes = []
    historical = []
    for a in att["hosts"]:
        h = a["host"]
        if a["confidence"] >= 0.5 and h not in obs["dns"] and h not in obs["http"]:
            # Seen in certificates but not in DNS today: an old name, not a live asset.
            historical.append({"host": h, "sources": cands.get(h, []), "reason": "not in DNS today"})
            continue
        wc = (obs.get("wildcard") or {}).get(apex_of(h))
        rec = obs["dns"].get(h) or {}
        if wc and a["confidence"] >= 0.5 and h not in obs["http"] and h not in scope.inventory and \
                set(rec.get("A", [])) | ({rec["CNAME"]} if rec.get("CNAME") else set()) <= set(wc):
            # Only the wildcard answers for it: no evidence the host really exists.
            historical.append({"host": h, "sources": cands.get(h, []), "reason": "answered only by wildcard DNS"})
            continue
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
                       "title": (obs["http"].get(h) or {}).get("title", ""),
                       "page_fetched": h in obs["http"],
                       "internal_ip": bool((obs["dns"].get(h) or {}).get("A")) and not getattr(scope, "local_lab", None)
                       and all(is_internal_ip(x) for x in (obs["dns"].get(h) or {}).get("A", [])),
                       "unreachable": (obs.get("unreachable") or {}).get(h)})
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
        "engine_version": ENGINE_VERSION,
        "scan_id": scan_id, "mode": mode, "organisation": scope.organisation, "observed_at": obs["observed_at"],
        "seed_domains": scope.seed_domains,
        "assets": sorted(assets, key=lambda a: (a["known"], a["environment"] == "Production", a["host"])),
        "lookalikes": lookalikes, "predictor": pred, "attribution_model": att["model"],
        "technologies": techs, "apis": apis, "cves": cves, "naive_cve_matches": naive,
        "third_parties": third["vendors"], "vendor_links": third["links"], "takeovers": third["takeovers"],
        "dangling_cnames": third.get("dangling", []), "historical_names": sorted(historical, key=lambda x: x["host"]),
        "exposures": exps, "findings": scored, "threat_intel": ti,
        "attack_graph": {"nodes": [{"id": n, **d} for n, d in G.nodes(data=True)],
                         "edges": [{"src": u, "dst": v, "key": k, **d} for u, v, k, d in G.edges(keys=True, data=True)]},
        "paths": top, "all_paths": risk.paths(G, limit=0), "fixes": fixes, "plan": plan,
        "jewels": [{"id": "jewel:" + j["id"], "name": j["name"], "risk": round(jr.get("jewel:" + j["id"], 0.0), 4)} for j in scope.crown_jewels],
        "audit": scope.audit, "timings": timings,
        "collection": {"certificate_search": obs.get("ct_status", []), "wordlist": words, "wildcard_dns": obs.get("wildcard", {}),
                       "rechecked_from_previous": len(recheck), "unreachable": obs.get("unreachable", {})},
    }
    # Only compare like with like: a scan made by an older TRACE version (different
    # discovery rules) would produce hundreds of "changes" that are really fixes.
    if prev and prev.get("engine_version") == ENGINE_VERSION:
        result["changes"] = diff(prev, result)
        result["baseline_note"] = None
    else:
        result["changes"] = []
        result["baseline_note"] = ("First scan of this target: this is the baseline." if not prev else
                                   "Baseline: the previous scan used an older TRACE version, so it is not compared.")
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
        "unreachable_hosts": len(obs.get("unreachable", {})),
        "internal_ip_assets": sum(1 for a in assets if a.get("internal_ip")),
        "historical_names": len(historical), "dangling_cnames": len(third.get("dangling", [])),
        "duration_s": round(sum(timings.values()), 2),
    }
    return result