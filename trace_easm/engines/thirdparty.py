"""Third-party discovery from DNS, mail records, scripts and nameservers."""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..models import ev
from ..util import apex_of, host_of

VENDORS = Path(__file__).resolve().parents[2] / "intel" / "vendors.json"


def _catalogue():
    return json.loads(VENDORS.read_text())["vendors"]


def _misspelling_of(name: str, cat) -> str | None:
    """'cloudfare.net' -> 'Cloudflare': a CNAME target one or two letters away from a known vendor."""
    from .threatintel import _lev
    d = apex_of(name)
    for v in cat:
        sd = apex_of(v["suffix"])
        if d != sd and d.rsplit(".", 1)[-1] == sd.rsplit(".", 1)[-1] and 0 < _lev(d, sd) <= 2 and len(sd) >= 8:
            return v["name"]
    return None


def _match(domain: str, cat):
    for v in cat:
        if domain == v["suffix"] or domain.endswith("." + v["suffix"]):
            return v
    return None


def discover(obs: dict, owned: list[str], seed_domains: list[str], carried_scripts: list[dict] | None = None) -> dict:
    """carried_scripts: script links from the last full scan, for a quick (DNS-only) re-check that
    fetched no pages, so vendors seen only in page HTML do not vanish between full scans."""
    at = obs["observed_at"]
    cat = _catalogue()
    vendors: dict[str, dict] = {}
    links: list[dict] = []
    takeovers: list[dict] = []
    dangling: list[dict] = []
    owned_set = set(owned)
    own_apexes = {apex_of(h) for h in owned} | set(seed_domains)

    def vend(domain):
        v = _match(domain, cat)
        if v:
            key = v["name"]
            base = {"name": v["name"], "category": v["category"], "criticality": v["criticality"], "domain": v["suffix"]}
        else:
            key = apex_of(domain)
            base = {"name": key, "category": "Unclassified third party", "criticality": 0.5, "domain": key}
        return vendors.setdefault(key, {**base, "assets": [], "relations": set(), "evidence": []}), v

    for h in owned:
        rec = obs["dns"].get(h) or {}
        cname = rec.get("CNAME")
        if cname and apex_of(cname) not in own_apexes:
            v, cv = vend(cname)
            e = ev("dns_cname", f"{h} CNAME {cname}", at)
            v["assets"].append(h)
            v["relations"].add("cname_to")
            v["evidence"].append(e.to_dict())
            links.append({"vendor": v["name"], "host": h, "relation": "cname_to", "evidence": [e.to_dict()], "confidence": 0.97})
            if rec.get("CNAME_target_status") == "NXDOMAIN":
                evid = [e.to_dict(), ev("dns_resolution", f"{cname} returns NXDOMAIN", at).to_dict()]
                typo = _misspelling_of(cname, cat)
                if rec.get("CNAME_target_domain_registered") is False:
                    # Nobody owns the target domain: anyone could register it and serve content on h.
                    tdom = apex_of(cname)
                    evid.append(ev("dns_ns", f"{tdom} has no name servers: the domain is not registered", at).to_dict())
                    takeovers.append({"host": h, "cname": cname, "vendor": v["name"], "takeover_prone": True, "verify": False,
                                      "unregistered_domain": tdom, "looks_like": typo, "confidence": 0.95, "evidence": evid})
                elif cv and not cv.get("takeover_prone"):
                    # Dangling, but this provider does not let a stranger claim the name: clean-up, not takeover.
                    dangling.append({"host": h, "cname": cname, "vendor": v["name"], "confidence": 0.9, "evidence": evid})
                else:
                    prone = bool(cv and cv.get("takeover_prone"))
                    takeovers.append({"host": h, "cname": cname, "vendor": v["name"], "takeover_prone": prone,
                                      "verify": not prone, "looks_like": typo, "confidence": 0.95 if prone else 0.6, "evidence": evid})
        http = obs["http"].get(h) or {}
        html = http.get("html", "")
        for s in http.get("scripts", []):
            d = host_of(s)
            if not d or apex_of(d) in own_apexes:
                continue
            v, _ = vend(d)
            tag = re.search(r'<script[^>]+src="' + re.escape(s) + r'"[^>]*>', html)
            sri = bool(tag and "integrity=" in tag.group(0))
            e = ev("html_script_tag", f'{h} loads <script src="{s}">' + ("" if sri else " without an integrity hash"), at)
            v["assets"].append(h)
            v["relations"].add("loads_script_from")
            v["evidence"].append(e.to_dict())
            links.append({"vendor": v["name"], "host": h, "relation": "loads_script_from", "script": s, "sri": sri,
                          "evidence": [e.to_dict()], "confidence": 0.98})
    for l in carried_scripts or []:
        if l["host"] not in owned_set or (obs["http"].get(l["host"]) or {}).get("scripts"):
            continue
        v, _ = vend(host_of(l["script"]))
        v["assets"].append(l["host"])
        v["relations"].add("loads_script_from")
        v["evidence"].extend(l["evidence"])
        links.append(dict(l, vendor=v["name"]))
    for apex in seed_domains:
        rec = obs["dns"].get(apex) or {}
        for mx in rec.get("MX", []):
            d = mx.split()[-1]
            v, _ = vend(d)
            v["relations"].add("mail_via")
            v["evidence"].append(ev("dns_mx", f"{apex} MX {mx}", at).to_dict())
        for txt in rec.get("TXT", []):
            for inc in re.findall(r"include:([\w.-]+)", txt):
                v, _ = vend(inc)
                v["relations"].add("spf_include")
                v["evidence"].append(ev("dns_spf", f"{apex} SPF include:{inc}", at).to_dict())
        for ns in rec.get("NS", []):
            v, _ = vend(ns)
            v["relations"].add("dns_provider")
            v["evidence"].append(ev("dns_ns", f"{apex} NS {ns}", at).to_dict())
    out = []
    for v in vendors.values():
        v["assets"] = sorted(set(v["assets"]))
        v["relations"] = sorted(v["relations"])
        reach = len(v["assets"])
        unpinned = any(l["vendor"] == v["name"] and l["relation"] == "loads_script_from" and not l["sri"] for l in links)
        reach_f = 0.6 + 0.1 * min(reach, 4)
        score = v["criticality"] * reach_f + (0.15 if unpinned else 0)
        basis = [
            ["Vendor criticality", f"{v['criticality']:.2f}" + (" (catalogue)" if v["category"] != "Unclassified third party"
                                                                else " (default for an unclassified vendor)")],
            ["Reach", f"x {reach_f:.1f} ({reach} bank asset{'s depend' if reach != 1 else ' depends'} on it)"],
        ]
        if unpinned:
            basis.append(["Scripts without SRI", "+ 0.15 (the vendor can change code on the bank's pages)"])
        tk = [t for t in takeovers if t["vendor"] == v["name"]]
        # A takeover only makes a vendor Critical once it is proven claimable: the provider lets strangers
        # claim names, or the target domain is unregistered. An unproven dangling CNAME stays High until
        # someone checks who owns the target domain.
        confirmed = [t for t in tk if t.get("takeover_prone") or t.get("unregistered_domain")]
        verification = "Not needed"
        if confirmed:
            score = max(score, 0.9)
            verification = "Confirmed from DNS"
            basis.append(["Takeover", "proven claimable from DNS: risk raised to at least 0.90 (Critical)"])
        elif tk:
            score = min(max(score, 0.7), 0.84)
            verification = "Needs verification"
            basis.append(["Possible takeover", "dangling CNAME, not proven claimable: held at High (0.70 to 0.84) "
                                               "until the target domain's owner is checked"])
        v["risk_score"] = round(min(score, 1.0), 2)
        v["risk"] = "Critical" if score >= 0.85 else "High" if score >= 0.65 else "Medium" if score >= 0.4 else "Low"
        basis.append(["Result", f"{v['risk_score']:.2f} = {v['risk']} (Critical >= 0.85, High >= 0.65, Medium >= 0.40)"])
        v["risk_basis"] = basis
        v["verification"] = verification
        v["unpinned_scripts"] = unpinned
        out.append(v)
    return {"vendors": sorted(out, key=lambda v: -v["risk_score"]), "links": links, "takeovers": takeovers, "dangling": dangling}
