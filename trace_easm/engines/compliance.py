"""Regulatory mapping: which RBI baseline control each outside-in finding is evidence for.

TRACE sees a bank from the internet only, so this is a pointer for the compliance and
security teams, not a compliance audit: a finding here is outside-in evidence of a possible
gap under a control; an empty control means "no gap seen from outside", never "compliant".

Sources (section letters and titles checked against the official texts on rbi.org.in):
- Reserve Bank of India (Small Finance Banks - Cybersecurity, Technology: Risk, Resilience and
  Assurance Framework) Directions, 2026. The Commercial Banks Directions of the same name use the
  same Chapter V sections, so the mapping holds for either.
- CERT-In Directions under section 70B(6) of the IT Act, 28 April 2022: listed incident types
  are reported to CERT-In within 6 hours of noticing them.
"""
from __future__ import annotations

FRAMEWORK = {
    "name": "RBI Cybersecurity, Technology: Risk, Resilience and Assurance Framework Directions, 2026",
    "part": "Chapter V - Baseline Cybersecurity and Resilience Requirements",
    "applies": "Small Finance Banks version, which applies to AU Small Finance Bank today; the Commercial Banks version has the same Chapter V sections, so the mapping still holds once AU becomes a universal bank",
    "sources": ["https://www.rbi.org.in/Scripts/BS_ViewMasDirections.aspx?id=13634",
                "https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=13643"],
    "caveat": "Outside-in evidence only. A finding points to a possible gap under a control; "
              "no finding means no gap was seen from the internet, not that the control is met.",
}

CONTROLS = {
    "A": "Inventory Management of Information Assets",
    "B": "Data Leak Prevention Strategy",
    "G": "Secure Configuration",
    "H": "Network Management and Security",
    "I": "Application Security Life Cycle",
    "K": "Patch, Vulnerability and Change Management",
    "L": "User Access Control / Management",
    "O": "Secure Mail and Messaging Systems",
    "Q": "Third-Party Arrangements",
    "V": "Anti-Phishing",
    "W": "Vulnerability Assessment and Penetration Test",
}

WHY = {
    "A": "The Directions expect an up-to-date inventory of information assets; these hosts belong to the bank but are not in its inventory.",
    "B": "Secrets or connection details visible in public places are data the bank's leak-prevention strategy should stop.",
    "G": "Baseline secure configuration: DNS records and settings that expose internal names or point to released resources, and certificate hygiene (CAA, expiry, wildcards).",
    "H": "Boundary defences: test, development and debug services reachable from the internet.",
    "I": "The Directions require development, test and production environments to be properly segregated, and security built into applications.",
    "K": "Vulnerabilities that apply should be patched in time; actively exploited ones (CISA KEV) through the emergency patch process.",
    "L": "User access credentials must be protected (multi-factor authentication is required for privileged users of critical systems); these credentials are exposed.",
    "O": "Secure mail measures should stop email spoofing of the bank (SPF, DKIM, DMARC) and look-alike domain abuse.",
    "Q": "Vendor risk: third-party services on the bank's names, takeover paths and unpinned vendor scripts.",
    "V": "Anti-phishing services should identify and take down phishing sites impersonating the bank.",
    "W": "Internet-facing systems fall under periodic VA/PT; these are internet-facing and carry applicable vulnerabilities.",
}

CERTIN = {
    "name": "CERT-In Directions, 28 April 2022 (section 70B(6), IT Act)",
    "rule": "Listed cyber incidents, including data leaks, unauthorised access and phishing, are reported to CERT-In within 6 hours of noticing them; "
            "the RBI Directions also require cyber incidents to be reported within six hours of detection on the DAKSH platform.",
    "source": "https://www.cert-in.org.in",
}


def _item(host: str, what: str, sev: str, kind: str) -> dict:
    return {"host": host, "what": what, "severity": sev, "kind": kind}


def assess(res: dict) -> dict:
    """Group the scan's findings by RBI control. Pure function of the scan result."""
    by: dict[str, list[dict]] = {k: [] for k in CONTROLS}
    assets = res.get("assets", [])
    for a in assets:
        if a.get("shadow"):
            by["A"].append(_item(a["host"], f"Owned ({round(a.get('confidence', 0) * 100)}% confidence) but not in the inventory", "medium", "shadow_asset"))
    for api in res.get("apis", []):
        if api.get("shadow"):
            by["A"].append(_item(api.get("host", ""), f"Undocumented API {api.get('endpoint', '')}", "medium", "shadow_api"))
            by["I"].append(_item(api.get("host", ""), f"Undocumented API {api.get('endpoint', '')}", "medium", "shadow_api"))
    for e in res.get("exposures", []):
        t, h, title = e.get("type"), e.get("host", ""), e.get("title", "")
        sev = "high" if e.get("severity", 0) >= 0.7 else "medium" if e.get("severity", 0) >= 0.4 else "low"
        if t == "nonprod_public":
            by["I"].append(_item(h, title or "Non-production environment reachable from the internet", sev, t))
            by["H"].append(_item(h, title or "Non-production environment reachable from the internet", sev, t))
        elif t in ("debug_enabled", "graphql_introspection"):
            by["I"].append(_item(h, title, sev, t))
            by["H"].append(_item(h, title, sev, t))
        elif t == "internal_name_public_dns":
            by["G"].append(_item(h, title or "Internal address published in public DNS", sev, t))
        elif t in ("subdomain_takeover", "dangling_cname"):
            by["G"].append(_item(h, title, sev, t))
            by["Q"].append(_item(h, title, sev, t))
        elif t == "end_of_life":
            by["K"].append(_item(h, title, sev, t))
        elif t.startswith(("spf_", "dmarc_", "dkim_")):
            by["O"].append(_item(h, title, sev, t))
            if t in ("dmarc_missing", "dmarc_none", "spf_missing", "spf_pass_all"):
                by["V"].append(_item(h, title, sev, t))
        elif t.startswith(("caa_", "cert_")):
            by["G"].append(_item(h, title, sev, t))
    for c in res.get("cves", []):
        if c.get("verdict") in ("Applicable", "Likely"):
            sev = "high" if c.get("verdict") == "Applicable" else "medium"
            what = f"{c['cve']} ({c.get('verdict', '').lower()}) in {c.get('product_name', '')} {c.get('version') or ''}".strip()
            if c.get("kev"):
                what += ": actively exploited (CISA KEV), emergency patch process"
            by["K"].append(_item(c["host"], what, sev, "cve"))
            by["W"].append(_item(c["host"], f"Internet-facing with {c['cve']}", sev, "cve"))
    for t in res.get("third_parties", []):
        if t.get("risk") in ("High", "Critical"):
            by["Q"].append(_item(", ".join((t.get("assets") or [])[:2]), f"{t.get('name')} ({t.get('category', '')}): {t.get('risk')} vendor risk", "high" if t.get("risk") == "Critical" else "medium", "vendor"))
    for lk in res.get("lookalikes", []):
        by["O"].append(_item(lk.get("host", ""), "Look-alike domain of the bank", "medium", "lookalike"))
        by["V"].append(_item(lk.get("host", ""), "Look-alike domain of the bank", "medium", "lookalike"))
    incidents = []
    for l in (res.get("threat_intel") or {}).get("leads", []):
        if l.get("status") not in ("Corroborated", "Lead"):
            continue
        sev = "high" if l.get("status") == "Corroborated" else "medium"
        kind, title = l.get("kind"), l.get("title", "")
        if kind == "credential":
            by["L"].append(_item(l.get("asset") or "", title, sev, kind))
        elif kind == "code_leak":
            by["B"].append(_item(l.get("asset") or "", title, sev, kind))
        elif kind == "phishing":
            by["V"].append(_item(l.get("asset") or "", title, sev, kind))
            by["O"].append(_item(l.get("asset") or "", title, sev, kind))
        if l.get("status") == "Corroborated" and kind in ("credential", "code_leak", "phishing", "ioc"):
            incidents.append({"lead": l.get("id"), "title": title, "kind": l.get("kind_label", kind),
                              "check": "Assess now whether this is a reportable incident (for example a data leak, unauthorised access or phishing). "
                                       "If it is, the 6-hour reporting clock runs from when it was noticed."})
    controls = []
    for k, title in CONTROLS.items():
        items = by[k]
        seen, uniq = set(), []
        for it in items:
            key = (it["host"], it["what"])
            if key not in seen:
                seen.add(key)
                uniq.append(it)
        status = ("Gap" if any(i["severity"] == "high" for i in uniq) else "Attention") if uniq else "No gap seen"
        controls.append({"section": k, "title": title, "status": status, "count": len(uniq), "why": WHY[k], "items": uniq})
    gaps = sum(1 for c in controls if c["status"] == "Gap")
    att = sum(1 for c in controls if c["status"] == "Attention")
    return {"framework": FRAMEWORK, "certin": CERTIN, "controls": controls, "incident_checks": incidents,
            "summary": {"gap": gaps, "attention": att, "no_gap_seen": len(controls) - gaps - att, "controls_checked": len(controls)}}