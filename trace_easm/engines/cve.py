"""CVE Precondition Reasoner.

Step 1, match: candidate CVEs for each detected product by version range.
Step 2, extract: structured preconditions per CVE (cached LLM output).
Step 3, verify: deterministic checks of each precondition against evidence.
Step 4, verdict: Applicable, Likely, Not applicable or Unknown.

  any required precondition refuted   -> Not applicable
  all required preconditions met      -> Applicable
  version met, others not observable  -> Likely
  version unknown, nothing refuted    -> Unknown

Unknown and Likely verdicts name the evidence that would settle them.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ..util import in_range, vcmp

INTEL = Path(__file__).resolve().parents[2] / "intel"


def load_intel():
    cves = json.loads((INTEL / "cves.json").read_text())["cves"]
    back = json.loads((INTEL / "backports.json").read_text())
    return cves, back


def _check(pre: dict, cve: dict, tech: dict, obs: dict, back: dict) -> tuple[str, str]:
    host = tech["host"]
    t = pre["type"]
    if t == "version":
        v = tech.get("version")
        if not v:
            return "unknown", "Version not visible from outside"
        hit = any(in_range(v, r["min"], r["max"]) for r in cve["affected"])
        rng = ", ".join(f"{r['min']} to {r['max']}" for r in cve["affected"])
        return ("met" if hit else "refuted"), f"Detected {tech['name']} {v}; affected {rng}"
    if t == "backport":
        build = tech.get("build")
        for e in back["exact"]:
            if e["product"] == tech["product"] and e["cve"] == cve["id"] and build and build.startswith(e["build_prefix"]):
                rev = build[len(e["build_prefix"]):]
                if rev.isdigit():
                    if int(rev) >= e["fixed_from"]:
                        return "refuted", f"Build {build} includes the distribution fix (fixed from revision {e['fixed_from']})"
                    return "met", f"Build {build} predates the distribution fix"
        for e in back["distro"]:
            if e["product"] == tech["product"] and e["cve"] == cve["id"] and e["version"] == tech.get("version") \
                    and (tech.get("distro") or "").lower() == e["distro"].lower():
                if e["status"] == "fixed":
                    return "refuted", e["reason"]
                return "unknown", e["reason"]
        if tech.get("distro"):
            return "unknown", f"{tech['distro']} build; no backport data for this version"
        return "met", "Upstream build with no distribution backports reported"
    if t == "probe":
        res = (obs.get("probes", {}).get(host) or {}).get(pre["path"])
        if res is None:
            return "unknown", ("Not tested: confirming this needs an exploit-style request (GET " + pre["path"] +
                               "), which TRACE never sends. Confirm with the asset owner, or patch.")
        ok = res["status"] < 400 and pre.get("expect", "") in res.get("body", "")
        return ("met" if ok else "refuted"), (f"Recorded lab check GET {pre['path']} -> {res['status']} "
                                              "(Acme Lab data; live scans never send this request)")
    if t == "probe_json":
        res = (obs.get("probes", {}).get(host) or {}).get(pre["path"])
        if res is None:
            return "unknown", "Not checked: would need GET " + pre["path"] + ", which TRACE does not request. Ask the asset owner."
        try:
            val = json.loads(res["body"]).get(pre["field"])
        except ValueError:
            return "unknown", "Response was not JSON"
        if val is None:
            return "unknown", f"{pre['field']} not reported"
        if pre["check"] == "jdk9plus":
            major = int(str(val).split(".")[0])
            return ("met" if major >= 9 else "refuted"), f"{pre['path']} reports java.version {val}"
        if pre["check"] == "is_war":
            return ("met" if str(val).lower() == "war" else "refuted"), f"{pre['path']} reports packaging {val}"
        return "unknown", "Unsupported check"
    if t == "port":
        ports = obs.get("ports", {}).get(host)
        if ports is None:
            return "unknown", "No authorised port check for this host"
        return ("met" if pre["port"] in ports else "refuted"), f"Open ports seen: {', '.join(map(str, ports))}"
    if t == "js_sink":
        bundles = {u: b for u, b in obs.get("js", {}).items() if f"//{host}/" in u and "jquery" not in u.lower()}
        if not bundles:
            return "unknown", "No application JavaScript collected for this host"
        hits = [u for u, b in bundles.items() if re.search(pre["pattern"], b)]
        if hits:
            return "met", f"Static scan found a DOM sink in {hits[0]}"
        return "refuted", f"Static scan of {len(bundles)} bundle(s) found no HTML sink (.text() used instead)"
    return "unknown", "Not observable from outside; ask the asset owner"


def reason(techs: list[dict], obs: dict) -> list[dict]:
    cves, back = load_intel()
    out = []
    for tech in techs:
        for cve in cves:
            if cve["product"] != tech["product"]:
                continue
            v = tech.get("version")
            if v and not any(in_range(v, r["min"], r["max"]) for r in cve["affected"]):
                continue
            checks = []
            for pre in cve["preconditions"]:
                status, why = _check(pre, cve, tech, obs, back)
                checks.append({"id": pre["id"], "text": pre["text"], "required": pre["required"], "type": pre["type"],
                               "status": status, "evidence": why})
            req = [c for c in checks if c["required"]]
            refuted = [c for c in req if c["status"] == "refuted"]
            unknown = [c for c in req if c["status"] == "unknown"]
            vmet = any(c["id"] == "version" and c["status"] == "met" for c in checks)
            if refuted:
                verdict = "Not applicable"
            elif not unknown:
                verdict = "Applicable"
            elif vmet:
                verdict = "Likely"
            else:
                verdict = "Unknown"
            # Confidence: detection confidence times how much of the decision rests on observed facts.
            decided = [c for c in req if c["status"] != "unknown"]
            base = tech["confidence"]
            if verdict == "Not applicable":
                conf = base * (0.75 + 0.2 * (1 if refuted[0]["type"] in ("port", "probe", "probe_json", "version") else 0.5))
            elif verdict == "Applicable":
                conf = base * 0.97
            elif verdict == "Likely":
                conf = base * (0.45 + 0.4 * len(decided) / max(1, len(req)))
            else:
                conf = 0.35
            gap = ""
            if unknown and verdict in ("Likely", "Unknown"):
                gap = "Would settle it: " + "; ".join(c["text"].rstrip(".") for c in unknown)
            out.append({"key": f"{cve['id']}@{tech['host']}", "cve": cve["id"], "host": tech["host"], "product": tech["product"],
                        "product_name": tech["name"], "version": v, "summary": cve["summary"], "cvss": cve["cvss"],
                        "epss": cve["epss"], "kev": cve["kev"], "verdict": verdict, "confidence": round(conf, 3),
                        "preconditions": checks, "evidence_gap": gap, "fix": cve["fix"], "effort": cve["effort"],
                        "explain": _explain_verdict(verdict, checks, refuted, unknown, cve)})
    order = {"Applicable": 0, "Likely": 1, "Unknown": 2, "Not applicable": 3}
    return sorted(out, key=lambda c: (order[c["verdict"]], -c["cvss"], c["key"]))


def naive_matches(techs: list[dict]) -> list[str]:
    """What plain version matching would report: every CVE whose product
    matches and whose range includes the version (or any version, if unknown)."""
    cves, _ = load_intel()
    out = []
    for tech in techs:
        for cve in cves:
            if cve["product"] == tech["product"] and (not tech.get("version") or any(in_range(tech["version"], r["min"], r["max"]) for r in cve["affected"])):
                out.append(f"{cve['id']}@{tech['host']}")
    return out


__all__ = ["reason", "naive_matches", "vcmp"]


def _explain_verdict(verdict, checks, refuted, unknown, cve) -> dict:
    """Why this verdict, and the smallest change in evidence that would change it."""
    met = [c["text"].rstrip(".") for c in checks if c["status"] == "met"]
    if verdict == "Not applicable":
        why = "Ruled out by a failed condition: " + refuted[0]["text"].rstrip(".") + ". Evidence: " + refuted[0].get("evidence", "")
        change = "It would count only if that condition became true, for example after a downgrade or a configuration change"
    elif verdict == "Applicable":
        why = "Every required condition is met: " + "; ".join(met)
        change = "Stops applying after the fix: " + cve["fix"]
    else:
        why = ("Met so far: " + "; ".join(met)) if met else "No required condition could be checked from outside"
        change = "Becomes Applicable if confirmed, Not applicable if refuted: " + "; ".join(c["text"].rstrip(".") for c in unknown)
    return {"why": why, "would_change": change}