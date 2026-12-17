"""Change detection between two scan snapshots."""
from __future__ import annotations


def diff(prev: dict, cur: dict) -> list[dict]:
    if not prev:
        return []
    ch = []

    def idx(res, section, key):
        return {key(x): x for x in res.get(section, [])}

    pa, ca = idx(prev, "assets", lambda a: a["host"]), idx(cur, "assets", lambda a: a["host"])
    for h in sorted(set(ca) - set(pa)):
        a = ca[h]
        ch.append({"type": "new_asset", "severity": "high" if not a["known"] else "info", "target": h,
                   "detail": f"New {'shadow ' if not a['known'] else ''}asset {h}: attributed at {round(a['confidence'] * 100)}%, classified {a['environment']}"})
    for h in sorted(set(pa) - set(ca)):
        ch.append({"type": "removed_asset", "severity": "info", "target": h, "detail": f"{h} no longer observed (name gone from DNS)"})
    for h in sorted(set(ca) & set(pa)):
        if ca[h]["environment"] != pa[h]["environment"]:
            ch.append({"type": "environment_change", "severity": "medium", "target": h,
                       "detail": f"{h} reclassified {pa[h]['environment']} -> {ca[h]['environment']}"})
    pt = idx(prev, "technologies", lambda t: (t["host"], t["product"]))
    ct = idx(cur, "technologies", lambda t: (t["host"], t["product"]))
    for k in sorted(set(ct) & set(pt)):
        if ct[k]["version"] != pt[k]["version"]:
            ch.append({"type": "version_change", "severity": "medium", "target": k[0],
                       "detail": f"{ct[k]['name']} on {k[0]}: {pt[k]['version']} -> {ct[k]['version']} (CVEs re-checked)"})
    for k in sorted(set(ct) - set(pt)):
        if k[0] in pa:
            ch.append({"type": "new_technology", "severity": "low", "target": k[0], "detail": f"{ct[k]['name']} {ct[k]['version'] or ''} detected on {k[0]}".strip()})
    # Vendors are identified by their domain, not their display name, so naming a vendor
    # that was previously unclassified (adobe.com -> Adobe) is not reported as a new vendor.
    pv = {v.get("domain") or v["name"] for v in prev.get("third_parties", [])}
    cur_by = {v.get("domain") or v["name"]: v for v in cur.get("third_parties", [])}
    for d in sorted(set(cur_by) - pv):
        n = cur_by[d]["name"]
        ch.append({"type": "new_third_party", "severity": "medium", "target": n, "detail": f"New third party: {n}"})
    pc = idx(prev, "cves", lambda c: c["key"])
    cc = idx(cur, "cves", lambda c: c["key"])
    flagged = ("Applicable", "Likely")
    for k in sorted(cc):
        was = pc.get(k, {}).get("verdict")
        now = cc[k]["verdict"]
        if now in flagged and was not in flagged:
            ch.append({"type": "new_vulnerability", "severity": "high", "target": cc[k]["host"], "detail": f"{cc[k]['cve']} now {now.lower()} on {cc[k]['host']}"})
        if was in flagged and now not in flagged:
            ch.append({"type": "resolved_vulnerability", "severity": "info", "target": cc[k]["host"], "detail": f"{cc[k]['cve']} no longer applies on {cc[k]['host']}"})
    for k in sorted(set(pc) - set(cc)):
        if pc[k]["verdict"] in flagged:
            ch.append({"type": "resolved_vulnerability", "severity": "info", "target": pc[k]["host"], "detail": f"{pc[k]['cve']} no longer applies on {pc[k]['host']}"})
    pa_ = idx(prev, "apis", lambda a: a["endpoint"])
    ca_ = idx(cur, "apis", lambda a: a["endpoint"])
    for k in sorted(set(ca_) - set(pa_)):
        ch.append({"type": "new_api", "severity": "medium" if ca_[k]["shadow"] else "low", "target": k, "detail": f"New API endpoint {k}"})
    pl = {l["id"]: l for l in (prev.get("threat_intel") or {}).get("leads", [])}
    for l in (cur.get("threat_intel") or {}).get("leads", []):
        if l["status"] not in ("Corroborated", "Lead"):
            continue
        was = pl.get(l["id"], {}).get("status")
        if was not in ("Corroborated", "Lead"):
            ch.append({"type": "new_threat_lead", "severity": "high" if l["severity"] in ("Critical", "High") else "medium",
                       "target": l["asset"] or l["id"], "detail": f"New threat-intel {l['status'].lower()}: {l['title']}"})
        elif was == "Lead" and l["status"] == "Corroborated":
            ch.append({"type": "threat_corroborated", "severity": "high", "target": l["asset"] or l["id"],
                       "detail": f"Lead now corroborated: {l['title']}"})
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    return sorted(ch, key=lambda c: order[c["severity"]])