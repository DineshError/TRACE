"""Exposure findings, explainable risk scores, attack paths, blast radius
and the cost-aware remediation optimiser.

Finding risk (each factor 0..1, weights configurable):
    R = C x (0.25 E + 0.20 A + 0.15 S + 0.25 X + 0.15 B)
    E exposure, A asset criticality, S severity, X exploitability,
    B business importance, C calibrated confidence.

Attack graph: internet -> asset (one edge per finding, probability 0.5 x R),
vendor -> asset, asset -> asset, asset -> crown jewel. A path's probability
is the product of its edges; a crown jewel's risk combines all paths with
noisy-OR, 1 - prod(1 - p). This treats paths as independent, which
overstates risk when paths share edges; it is a ranking aid, not a forecast.

Optimiser: greedy weighted set cover. At each step pick the fix with the
largest drop in total crown-jewel risk per unit of effort.
"""
from __future__ import annotations

import json
from pathlib import Path

import networkx as nx

from ..models import ev
from ..util import vcmp

EOL_FILE = Path(__file__).resolve().parents[2] / "intel" / "eol.json"

WEIGHTS = {"E": 0.25, "A": 0.20, "S": 0.15, "X": 0.25, "B": 0.15}
ENV_W = {"Production": 1.0, "UAT": 0.7, "Development": 0.6, "QA": 0.5, "Testing": 0.5, "Sandbox": 0.4}
TAG_W = {"customer_data": 1.0, "payments": 1.0, "login": 0.9}
EXPLOIT_SCALE = 0.5  # turns a 0..1 risk score into a modelled chance of successful exploitation
VENDOR_PRIOR = 0.08   # yearly chance a given vendor is compromised (illustrative modelling assumption)


def exposures(assets: list[dict], apis: list[dict], third: dict, obs: dict, techs: list[dict] = ()) -> list[dict]:
    at = obs["observed_at"]
    out = []
    eol = {e["product"]: e for e in json.loads(EOL_FILE.read_text())["products"]}
    for t in techs:
        e = eol.get(t["product"])
        if e and t.get("version") and vcmp(t["version"], e["supported_from"]) < 0:
            out.append({"key": f"eol:{t['product']}@{t['host']}", "type": "end_of_life", "host": t["host"], "severity": 0.6,
                        "exploitability": 0.4, "title": f"{t['name']} {t['version']} is end-of-life (no security fixes)",
                        "confidence": round(t["confidence"] * 0.9, 3), "product": t["product"], "product_name": t["name"],
                        "evidence": t["evidence"][:2] + [ev("eol_catalogue", e["note"], at).to_dict()]})
    for a in assets:
        h = a["host"]
        if a["environment"] != "Production" and a.get("internal_ip"):
            # A private address is not reachable from the internet: the issue is the internal
            # name leaking into public DNS (it tells attackers what exists inside).
            ip = (obs["dns"].get(h) or {}).get("A", ["?"])[0]
            out.append({"key": f"internal_name@{h}", "type": "internal_name_public_dns", "host": h, "severity": 0.2,
                        "exploitability": 0.05,
                        "title": f"Internal {a['environment'].lower()} host name published in public DNS (private address {ip})",
                        "confidence": a["env_confidence"],
                        "evidence": [ev("dns", f"{h} resolves to private address {ip}", at).to_dict(),
                                     ev("environment_classifier", "; ".join(a["env_cues"]), at).to_dict()]})
        elif a["environment"] != "Production" and (obs["http"].get(h) or obs["dns"].get(h, {}).get("A")):
            out.append({"key": f"nonprod_public@{h}", "type": "nonprod_public", "host": h, "severity": 0.5, "exploitability": 0.3,
                        "title": f"{a['environment']} environment reachable from the internet", "confidence": a["env_confidence"],
                        "evidence": [ev("dns", f"{h} resolves in DNS and answers", at).to_dict(),
                                     ev("environment_classifier", "; ".join(a["env_cues"]), at).to_dict()]})
        html = (obs["http"].get(h) or {}).get("html", "")
        console = (obs.get("probes", {}).get(h) or {}).get("/console")
        if "Debugger active" in html or (console and "Debugger" in console.get("body", "")):
            out.append({"key": f"debug@{h}", "type": "debug_enabled", "host": h, "severity": 0.9, "exploitability": 0.9,
                        "title": "Debug mode and interactive debugger exposed", "confidence": 0.95,
                        "evidence": [ev("authorised_probe" if console else "html", "GET /console -> Werkzeug Debugger console" if console else "Debugger active", at).to_dict()]})
    for api in apis:
        if api["auth"].startswith("None (introspection"):
            out.append({"key": f"graphql@{api['host']}", "type": "graphql_introspection", "host": api["host"], "severity": 0.6,
                        "exploitability": 0.5, "title": "GraphQL API answers introspection without credentials", "confidence": 0.9,
                        "evidence": api["evidence"][-1:]})
    for t in third["takeovers"]:
        out.append({"key": f"takeover@{t['host']}", "type": "subdomain_takeover", "host": t["host"],
                    "severity": 0.95 if t.get("unregistered_domain") else 0.9,
                    "exploitability": 0.7 if t["takeover_prone"] else 0.4,
                    "title": ((f"CNAME points to the unregistered domain {t['unregistered_domain']}: anyone could register it and take over this name"
                               if t.get("unregistered_domain") else
                               f"Dangling CNAME to {t['vendor']} can be claimed" if t["takeover_prone"]
                               else f"Dangling CNAME to {t['vendor']}: check whether it can be claimed")
                              + (f" (looks like a misspelling of {t['looks_like']})" if t.get("looks_like") else "")),
                    "confidence": t["confidence"], "evidence": t["evidence"]})
    for d in third.get("dangling", []):
        out.append({"key": f"dangling@{d['host']}", "type": "dangling_cname", "host": d["host"], "severity": 0.2,
                    "exploitability": 0.05, "title": f"Dangling CNAME to {d['vendor']} (DNS clean-up; {d['vendor']} does not allow claiming it)",
                    "confidence": d["confidence"], "evidence": d["evidence"]})
    return out


def _host_factors(host, assets_by, scope, obs):
    a = assets_by[host]
    http = obs["http"].get(host) or {}
    behind_cdn = "cloudedge" in (http.get("headers", {}).get("Via", "") + (obs["dns"].get(host) or {}).get("CNAME", ""))
    E = 0.6 if behind_cdn else 1.0
    A = min(1.0, ENV_W.get(a["environment"], 0.5) + (0.2 if a.get("prod_twin") else 0))
    tag = scope.business_tags.get(host) or scope.business_tags.get((a.get("prod_twin") or {}).get("twin_of", ""))
    B = TAG_W.get(tag, 0.4) * (1.0 if scope.business_tags.get(host) else 0.8 if tag else 1.0)
    return E, A, B, tag


def score(findings: list[dict], cves: list[dict], assets: list[dict], scope, obs) -> list[dict]:
    assets_by = {a["host"]: a for a in assets}
    scored = []
    for c in cves:
        if c["verdict"] not in ("Applicable", "Likely") or c["host"] not in assets_by:
            continue
        E, A, B, tag = _host_factors(c["host"], assets_by, scope, obs)
        S = c["cvss"] / 10
        X = max(c["epss"], 1.0 if c["kev"] else 0.0)
        C = c["confidence"]
        scored.append({"key": c["key"], "kind": "cve", "host": c["host"], "title": f"{c['cve']} in {c['product_name']} {c['version'] or ''}".strip(),
                       "factors": {"E": E, "A": A, "S": S, "X": X, "B": B, "C": C}, "business_tag": tag,
                       "product": c["product"], "product_name": c["product_name"], "fix": c["fix"], "effort": c["effort"]})
    for f in findings:
        if f["host"] in assets_by:
            E, A, B, tag = _host_factors(f["host"], assets_by, scope, obs)
        elif f.get("domain_level"):
            # Domain-wide settings (mail policy, wildcard certificates) protect the bank's brand and every
            # host under it, not one asset: full exposure, criticality of a production domain.
            E, A, B, tag = 1.0, ENV_W.get("Production", 0.9), 0.8, "brand"
        else:
            continue
        scored.append({"key": f["key"], "kind": f["type"], "host": f["host"], "title": f["title"],
                       "factors": {"E": E, "A": A, "S": f["severity"], "X": f["exploitability"], "B": B, "C": f["confidence"]},
                       "business_tag": tag})
    for s in scored:
        fa = s["factors"]
        s["risk"] = round(fa["C"] * sum(WEIGHTS[k] * fa[k] for k in WEIGHTS), 3)
        s["factors"] = {k: round(v, 3) for k, v in fa.items()}
    return sorted(scored, key=lambda s: -s["risk"])


def attack_graph(scored: list[dict], assets: list[dict], third: dict, scope, obs) -> nx.MultiDiGraph:
    G = nx.MultiDiGraph()
    G.add_node("internet", kind="internet")
    owned = {a["host"]: a for a in assets}
    for s in scored:
        if s["kind"] == "nonprod_public" or s["kind"].startswith(("spf_", "dmarc_", "dkim_", "caa_", "cert_")):
            # Exposure raises other findings' scores; mail and certificate hygiene enable phishing and
            # impersonation, not a step into the bank's systems. Neither is an exploit edge.
            continue
        G.add_edge("internet", s["host"], key=s["key"], q=round(EXPLOIT_SCALE * s["risk"], 4), kind="exploit", title=s["title"])
    for v in third["vendors"]:
        vid = "vendor:" + v["name"]
        script_links = [l for l in third["links"] if l["vendor"] == v["name"] and l["relation"] == "loads_script_from"]
        cname_links = [l for l in third["links"] if l["vendor"] == v["name"] and l["relation"] == "cname_to"]
        if not script_links and not cname_links:
            continue
        G.add_edge("internet", vid, key=f"compromise@{v['name']}", q=round(VENDOR_PRIOR * (0.5 + v["criticality"]), 3),
                   kind="vendor_compromise", title=f"{v['name']} is compromised")
        for l in script_links:
            G.add_edge(vid, l["host"], key=f"script@{v['name']}>{l['host']}", q=0.1 if l["sri"] else 0.9, kind="loads_script_from",
                       title="Malicious script runs in the page")
        for l in cname_links:
            if not any(t["host"] == l["host"] for t in third["takeovers"]):
                G.add_edge(vid, l["host"], key=f"cdn@{v['name']}>{l['host']}", q=0.3, kind="cname_to", title="Edge serves altered content")
    logins = [h for h, t in scope.business_tags.items() if t == "login" and h in owned]
    for t in third["takeovers"]:
        for lh in logins:
            G.add_edge(t["host"], lh, key=f"cookie@{t['host']}>{lh}", q=0.4, kind="shares_cookie_scope",
                       title="Claimed subdomain can set cookies for the parent domain")
    for j in scope.crown_jewels:
        jid = "jewel:" + j["id"]
        G.add_node(jid, kind="jewel", name=j["name"])
        for h in j.get("serves_via", []):
            if h in owned:
                G.add_edge(h, jid, key=f"serves@{h}", q=0.9, kind="depends_on", status="observed", title="Analyst-tagged dependency")
        for h, a in owned.items():
            text = ((obs["http"].get(h) or {}).get("html", ""))
            hit = [m for m in j.get("leak_markers", []) if m in text]
            if hit and h not in j.get("serves_via", []):
                G.add_edge(h, jid, key=f"leak@{h}", q=0.6, kind="depends_on", status="inferred",
                           title=f"Page reveals {hit[0]}")
            tw = (a.get("prod_twin") or {}).get("twin_of")
            if tw in j.get("serves_via", []) and not hit:
                G.add_edge(h, jid, key=f"twin@{h}", q=0.35, kind="depends_on", status="inferred",
                           title=f"Copy of {tw}, may share its backend")
    return G


def paths(G: nx.MultiDiGraph, removed: set = frozenset(), limit: int = 40) -> list[dict]:
    out = []
    for jid in [n for n, d in G.nodes(data=True) if d.get("kind") == "jewel"]:
        for ep in nx.all_simple_edge_paths(G, "internet", jid, cutoff=4):
            if any(e in removed for e in ep):
                continue
            p = 1.0
            for u, v, k in ep:
                p *= G.edges[u, v, k]["q"]
            out.append({"jewel": jid, "edges": [list(e) for e in ep], "p": p})
    out.sort(key=lambda x: -x["p"])
    return out[:limit] if limit else out


def jewel_risk(ps: list[dict]) -> dict[str, float]:
    risk: dict[str, float] = {}
    for p in ps:
        risk[p["jewel"]] = 1 - (1 - risk.get(p["jewel"], 0.0)) * (1 - p["p"])
    return risk


def candidate_fixes(G: nx.MultiDiGraph, scored: list[dict], assets: list[dict], third: dict, seed_domains=()) -> list[dict]:
    def nm(h):
        return h.split(".")[0] if any(h.endswith("." + s) for s in seed_domains) else h
    fixes = []
    by_host_prod: dict[tuple, list] = {}
    for s in scored:
        if s["kind"] == "cve":
            by_host_prod.setdefault((s["host"], s["product"]), []).append(s)
    for (h, prod), items in by_host_prod.items():
        fixes.append({"id": f"patch:{prod}@{h}", "title": f"{items[0]['fix']} on {nm(h)}",
                      "effort": max(i["effort"] for i in items), "edges": [["internet", h, i["key"]] for i in items]})
    for s in scored:
        if s["kind"] == "debug_enabled":
            fixes.append({"id": f"debug:{s['host']}", "title": f"Turn off debug mode on {nm(s['host'])}", "effort": 1,
                          "edges": [["internet", s["host"], s["key"]]]})
        if s["kind"] == "graphql_introspection":
            fixes.append({"id": f"graphql:{s['host']}", "title": f"Require auth and disable introspection on {nm(s['host'])} GraphQL",
                          "effort": 1, "edges": [["internet", s["host"], s["key"]]]})
        if s["kind"] == "end_of_life":
            fixes.append({"id": f"eol:{s['host']}:{s['key']}", "title": f"Upgrade end-of-life software on {nm(s['host'])}", "effort": 3,
                          "edges": [["internet", s["host"], s["key"]]]})
        if s["kind"] == "subdomain_takeover":
            fixes.append({"id": f"dns:{s['host']}", "title": f"Remove the dangling {nm(s['host'])} CNAME", "effort": 1,
                          "edges": [["internet", s["host"], s["key"]]]})
    for a in assets:
        if a["environment"] != "Production":
            es = [["internet", a["host"], k] for _, _, k in G.in_edges(a["host"], keys=True) if _ == "internet"]
            if es:
                fixes.append({"id": f"restrict:{a['host']}", "title": f"Move {nm(a['host'])} behind VPN (no public access)",
                              "effort": 2, "edges": es})
    for v in third["vendors"]:
        vid = "vendor:" + v["name"]
        script = [[vid, l["host"], f"script@{v['name']}>{l['host']}"] for l in third["links"]
                  if l["vendor"] == v["name"] and l["relation"] == "loads_script_from" and not l["sri"]]
        if script:
            fixes.append({"id": f"sri:{v['name']}", "title": f"Pin {v['name']} scripts with integrity hashes (SRI)", "effort": 1, "edges": script})
        if G.has_node(vid) and v["criticality"] >= 0.7:
            fixes.append({"id": f"replace:{v['name']}", "title": f"Replace or self-host {v['name']}", "effort": 8,
                          "edges": [["internet", vid, f"compromise@{v['name']}"]]})
    for f in fixes:
        f["edges"] = [e for e in f["edges"] if G.has_edge(e[0], e[1], e[2])]
    return [f for f in fixes if f["edges"]]


def optimise(G: nx.MultiDiGraph, fixes: list[dict]) -> dict:
    allp = paths(G, limit=0)
    base = sum(jewel_risk(allp).values())
    chosen, removed, steps, cum = [], set(), [], 0

    def total(rem):
        live = [p for p in allp if not any(tuple(e) in rem for e in p["edges"])]
        return sum(jewel_risk(live).values())

    cur = base
    while True:
        best, best_ratio, best_after = None, 0.0, cur
        for f in fixes:
            if f["id"] in chosen:
                continue
            rem = removed | {tuple(e) for e in f["edges"]}
            after = total(rem)
            ratio = (cur - after) / f["effort"]
            if ratio > best_ratio + 1e-9:
                best, best_ratio, best_after = f, ratio, after
        if not best or cur - best_after < 0.005 * max(base, 1e-9):
            break
        chosen.append(best["id"])
        removed |= {tuple(e) for e in best["edges"]}
        cum += best["effort"]
        cur = best_after
        steps.append({"fix": best["id"], "title": best["title"], "effort": best["effort"], "cumulative_effort": cum,
                      "risk_after": round(cur, 4), "removed_share": round((base - cur) / base, 4) if base else 0})
    return {"base_risk": round(base, 4), "steps": steps}


def blast_radius(G: nx.MultiDiGraph, vendor_name: str) -> dict:
    vid = "vendor:" + vendor_name
    if not G.has_node(vid):
        return {"vendor": vendor_name, "assets": [], "jewels": [], "edges": []}
    reach = nx.descendants(G, vid)
    edges = [[u, v, k] for u, v, k in G.edges(keys=True) if (u == vid or u in reach) and v in reach]
    return {"vendor": vendor_name, "assets": sorted(n for n in reach if not n.startswith(("jewel:", "vendor:"))),
            "jewels": sorted(n for n in reach if n.startswith("jewel:")), "edges": edges}