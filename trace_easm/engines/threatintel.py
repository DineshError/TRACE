"""Phase 4: threat intelligence.

Turns raw mentions from lawful sources (licensed breach data, approved leak-site
monitoring, public code search, public IOC and phishing feeds, TRACE's own
certificate-transparency scan) into leads about the organisation.

Three steps, each explainable:

1. Entity resolution. Is this mention about *us*? Evidence-weighted log-odds
   over features such as "email domain is one of our apex domains", "IP is one
   of our discovered assets" or "phishing domain imitates our brand". Look-alike
   companies (acme-labs vs acme-lab) are pushed away, not pulled in.
2. Corroboration. Mentions about the same thing are grouped. A lead counts as
   corroborated only with two independent sources, or one reliable source plus a
   technical match from TRACE's own scan. Everything else stays a lead, as the
   bank's guardrails require.
3. Impact. Confidence = P(ours) x (1 - prod(1 - source reliability)). Severity
   follows the kind of lead and the business role of the linked asset. Leaked
   credentials and secrets that are corroborated become entry points in the
   attack graph, so they flow into risk and the remediation plan.

Safety: passwords and secret values are never stored. Only a flag, a masked
value and an internal hash for grouping are kept, and nothing here ever tries a
credential.
"""
from __future__ import annotations

import hashlib
import math
import re

from ..util import apex_of

# Admiralty-style source reliability (A = completely reliable ... E = unreliable)
RELIABILITY = {"A": 0.9, "B": 0.75, "C": 0.5, "D": 0.3, "E": 0.15, "F": 0.05}

WEIGHTS = {
    "bias": -2.0,
    "org_domain": 4.5,        # email / host / URL under one of our apex domains
    "owned_host": 2.0,        # host is an asset TRACE discovered and attributed
    "owned_ip": 3.0,          # IP belongs to one of our discovered assets
    "impersonation": 5.0,     # phishing domain imitates our brand
    "scan_lookalike": 2.0,    # TRACE's own scan also flagged the domain as a look-alike
    "brand_mention": 1.2,     # brand keyword in the text, no hard indicator
    "foreign_domain": -4.0,   # names domains, none of them ours: probably another company
}
WHY = {
    "org_domain": "Indicator sits under our apex domain",
    "owned_host": "Names an asset TRACE discovered",
    "owned_ip": "IP belongs to one of our assets",
    "impersonation": "Domain imitates our brand",
    "scan_lookalike": "TRACE's own scan flagged this look-alike",
    "brand_mention": "Mentions our brand by name",
    "foreign_domain": "Only names other organisations' domains",
}
KIND_BASE = {"credential": 0.8, "code_leak": 0.85, "ioc": 0.75, "phishing": 0.6, "mention": 0.3}
KIND_LABEL = {"credential": "Leaked credential", "code_leak": "Secret in public code", "ioc": "Indicator of compromise",
              "phishing": "Phishing / impersonation", "mention": "Underground mention"}
TAG_BOOST = {"login": 1.15, "payments": 1.15, "customer_data": 1.1}
HOMOGLYPH = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a")]


def _sig(x: float) -> float:
    return 1 / (1 + math.exp(-x))


def _compact(s: str) -> str:
    s = s.lower()
    for a, b in HOMOGLYPH:
        s = s.replace(a, b)
    return re.sub(r"[^a-z]", "", s)


def _lev(a: str, b: str) -> int:
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def brand_tokens(scope) -> list[str]:
    """acme-lab.example -> 'acmelab'; au.bank.in -> 'aubank'."""
    out = []
    for apex in scope.seed_domains:
        label = apex[: -len(apex.split(".", 1)[1]) - 1] if apex.count(".") >= 1 else apex
        two = apex.split(".")
        if len(two) >= 3:  # au.bank.in: brand is 'au' + 'bank'
            label = "".join(two[:-1])
        out.append(_compact(label))
    return [t for t in dict.fromkeys(out) if len(t) >= 3]


def imitates(domain: str, scope) -> bool:
    """True when a domain outside our scope looks built to pass as us."""
    if scope.in_scope(domain):
        return False
    body = _compact(domain.rsplit(".", 1)[0])
    for b in brand_tokens(scope):
        if b in body or _lev(body, b) <= max(1, len(b) // 6):
            return True
    return False


LURES = {"login", "signin", "logon", "secure", "netbanking", "ebanking", "kyc", "verify", "verification", "update",
         "rewards", "reward", "otp", "auth", "account", "accounts", "card", "cards", "offer", "offers", "refund", "support",
         "helpdesk", "customercare", "bonus", "pay"}


def phishing_like(domain: str, scope) -> bool:
    """Brand imitation plus a lure word (aubank-kyc, demobank-login): the shape of a
    phishing domain. A merely similar company name (acme-labs, demo-banks-ltd) is not."""
    if not imitates(domain, scope):
        return False
    body = domain.lower().rsplit(".", 1)[0]
    toks = set(re.split(r"[.\-0-9_]+", body))
    if toks & LURES:
        return True
    comp = _compact(body)
    return any(comp.startswith(b + w) or comp.endswith(w + b) or comp.startswith(w + b) for b in brand_tokens(scope) for w in LURES)


def mask_email(e: str) -> str:
    user, _, dom = e.partition("@")
    return (user[:1] + "•" * max(2, len(user) - 1) + "@" + dom) if dom else "•••"


def _hash(s: str) -> str:
    return hashlib.sha256(s.lower().encode()).hexdigest()[:12]


def sanitise(m: dict) -> dict:
    """Drop anything that could carry a live secret before it is stored."""
    m = dict(m)
    for k in ("password", "secret_value", "token", "cookie", "hash"):
        m.pop(k, None)
    if isinstance(m.get("secret"), dict):
        m["secret"] = {"kind": m["secret"].get("kind", "secret"), "masked": m["secret"].get("masked", "••••")}
    return m


def _domains(ind: dict) -> list[str]:
    ds = list(ind.get("domains", [])) + list(ind.get("hosts", []))
    ds += [e.split("@", 1)[1] for e in ind.get("emails", []) if "@" in e]
    ds += [re.sub(r"^[a-z]+://", "", u).split("/")[0].split(":")[0] for u in ind.get("urls", [])]
    return [d.lower() for d in dict.fromkeys(ds) if d]


def resolve(m: dict, scope, owned: dict, owned_ips: dict, lookalike_hosts: set) -> dict:
    ind = m.get("indicators", {}) or {}
    doms = _domains(ind)
    feats = {}
    ours_dom = [d for d in doms if scope.in_scope(d) or apex_of(d) in scope.seed_domains]
    if ours_dom:
        feats["org_domain"] = 1
    if any(d in owned for d in doms):
        feats["owned_host"] = 1
    if any(ip in owned_ips for ip in ind.get("ips", [])):
        feats["owned_ip"] = 1
    imp = [d for d in doms if m.get("kind") == "phishing" and imitates(d, scope)]
    if imp:
        feats["impersonation"] = 1
    if any(d in lookalike_hosts for d in doms):
        feats["scan_lookalike"] = 1
    text = (m.get("text") or "").lower()
    if any(re.search(r"\b" + re.escape(k) + r"\b", text) for k in scope.keywords) or \
            any(_compact(w) in brand_tokens(scope) for w in re.findall(r"[a-z]+[\s-][a-z]+", text)):
        feats["brand_mention"] = 1
    if doms and not ours_dom and not imp:
        feats["foreign_domain"] = 1
    logit = WEIGHTS["bias"] + sum(WEIGHTS[k] for k in feats)
    return {"p_org": round(_sig(logit), 4), "features": [{"feature": k, "weight": WEIGHTS[k], "why": WHY[k]} for k in feats],
            "domains": doms}


def _group_key(m: dict) -> str:
    ind = m.get("indicators", {}) or {}
    if m["kind"] == "credential" and ind.get("emails"):
        return "cred:" + _hash(ind["emails"][0])
    if m["kind"] == "code_leak":
        return "code:" + (m.get("secret", {}).get("masked", "") + "|" + ",".join(ind.get("hosts", [])))
    if m["kind"] in ("ioc", "phishing"):
        v = (ind.get("urls") or ind.get("domains") or ind.get("hosts") or ind.get("ips") or [m["id"]])[0]
        if m["kind"] == "phishing":
            v = _domains(ind)[0] if _domains(ind) else v
        return f"{m['kind']}:{v}"
    return "mention:" + m["id"]


def analyse(mentions: list[dict], scope, assets: list[dict], lookalikes: list[dict], observed_at: str,
            ct_candidates: list[str] = ()) -> dict:
    owned = {a["host"]: a for a in assets}
    owned_ips = {a["ip"]: a["host"] for a in assets if a.get("ip")}
    look_hosts = {l["host"] for l in lookalikes}
    items = [sanitise(m) for m in mentions if (m.get("first_seen") or "") <= observed_at]
    # TRACE's own CT scan is a source too: each look-alike it found is a phishing mention.
    for l in lookalikes:
        items.append({"id": "scan:" + l["host"], "kind": "phishing", "source": "TRACE certificate-transparency scan",
                      "reliability": "A", "first_seen": observed_at, "url": "", "text": l["why"],
                      "indicators": {"domains": [l["host"]]}})
    # Certificates issued for phishing-shaped names are an early warning even when
    # TRACE never visits the site (it is outside scope).
    look_set = {l["host"] for l in lookalikes}
    for h in sorted(set(ct_candidates)):
        if h not in look_set and phishing_like(h, scope):
            items.append({"id": "ct:" + h, "kind": "phishing", "source": "Certificate transparency (look-alike certificate)",
                          "reliability": "C", "first_seen": observed_at, "url": f"https://crt.sh/?q={h}",
                          "text": "A TLS certificate was issued for a name that imitates the brand with a lure word. TRACE did not visit it.",
                          "indicators": {"domains": [h]}})
    resolved = []
    for m in items:
        r = resolve(m, scope, owned, owned_ips, look_hosts)
        resolved.append({**m, **r})

    groups: dict[str, list[dict]] = {}
    for m in resolved:
        groups.setdefault(_group_key(m), []).append(m)

    leads = []
    for key, ms in groups.items():
        p_org = max(m["p_org"] for m in ms)
        best = max(ms, key=lambda m: m["p_org"])
        kind = best["kind"]
        srcs = {}
        for m in ms:
            srcs.setdefault(m["source"], m)
        rels = [RELIABILITY.get(m.get("reliability", "E"), 0.15) for m in srcs.values()]
        support = 1 - math.prod(1 - r for r in rels)
        feats = {f["feature"] for m in ms for f in m["features"]}
        technical = bool(feats & {"owned_host", "owned_ip", "scan_lookalike"})
        corroborated = len(srcs) >= 2 or (max(rels) >= 0.75 and technical and kind != "credential")
        conf = round(p_org * support, 3)
        status = ("Not ours" if p_org < 0.2 else "Needs review" if p_org < 0.5
                  else "Corroborated" if corroborated else "Lead")
        defensive = next((m["defensive_hint"] for m in ms if m.get("defensive_hint")), None)
        if defensive and kind == "phishing" and status in ("Lead", "Needs review"):
            status = "Needs review"   # probably the bank's own registration: confirm, don't raise an alarm
        ind = best.get("indicators", {}) or {}
        host = next((d for d in best["domains"] if d in owned), None) or \
            next((owned_ips[ip] for ip in ind.get("ips", []) if ip in owned_ips), None)
        if not host and best.get("service_hint") in owned:
            host = best["service_hint"]
        tag = scope.business_tags.get(host or "", "")
        sev_score = KIND_BASE[kind] * TAG_BOOST.get(tag, 1.0) * conf
        severity = "Critical" if sev_score >= 0.7 else "High" if sev_score >= 0.5 else "Medium" if sev_score >= 0.3 else "Low"
        shown = {}
        if ind.get("emails"):
            shown["accounts"] = [mask_email(e) for e in ind["emails"]]
        for k in ("hosts", "domains", "ips", "urls"):
            if ind.get(k):
                shown[k] = ind[k]
        if best.get("secret"):
            shown["secret"] = best["secret"]
        leads.append({
            "id": "ti:" + _hash(key), "kind": kind, "kind_label": KIND_LABEL[kind], "status": status,
            "p_org": round(p_org, 3), "confidence": conf, "severity": severity if status in ("Corroborated", "Lead") else "Info",
            "asset": host, "business_tag": tag or None, "indicators": shown,
            "password_exposed": any(m.get("password_exposed") for m in ms),
            "title": _title(kind, shown, host, scope.seed_domains), "summary": best.get("text", ""),
            "first_seen": min(m.get("first_seen", observed_at) for m in ms),
            "sources": [{"name": s, "reliability": m.get("reliability", "E"), "seen": m.get("first_seen"), "ref": m.get("url", ""),
                         "mention": m["id"]} for s, m in srcs.items()],
            "mentions": [m["id"] for m in ms],
            "evidence": sorted({(f["feature"], f["weight"], f["why"]) for m in ms for f in m["features"]}, key=lambda x: -abs(x[1])),
            "defensive_hint": defensive,
            "corroboration": (defensive + ": probably the bank's own defensive registration" if defensive and status == "Needs review" else
                              f"{len(srcs)} independent sources" if len(srcs) >= 2 else
                              "1 reliable source + TRACE scan match" if corroborated else
                              "Single source: treat as a lead until corroborated"),
            "action": ("Confirm with the bank's domain team that it owns this name, then add it to the inventory." if defensive and status == "Needs review"
                       else _action(kind, host, shown)),
        })
    leads = [{**l, "evidence": [{"feature": f, "weight": w, "why": y} for f, w, y in l["evidence"]]} for l in leads]
    order = {"Corroborated": 0, "Lead": 1, "Needs review": 2, "Not ours": 3}
    sev = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Info": 4}
    leads.sort(key=lambda l: (order[l["status"]], sev[l["severity"]], -l["confidence"]))
    counts = {s: sum(1 for l in leads if l["status"] == s) for s in order}
    return {"leads": leads, "counts": counts, "mentions_in": len(items)}


def _title(kind, shown, host, seeds=()):
    def nm(h):
        if not h:
            return ""
        for s in seeds:
            if h.endswith("." + s):
                return h[: -len(s) - 1]
        return h
    if kind == "credential":
        acct = (shown.get("accounts") or ["an account"])[0]
        return f"Credential for {acct}" + (f" (used on {nm(host)})" if host else "")
    if kind == "code_leak":
        s = shown.get("secret", {}).get("kind", "Secret")
        return f"{s} for {nm(host) or 'an asset'} in public code"
    if kind == "ioc":
        return f"{nm(host) or (shown.get('hosts') or shown.get('domains') or shown.get('ips') or ['indicator'])[0]} listed in a threat feed"
    if kind == "phishing":
        return f"Look-alike site {(shown.get('domains') or ['?'])[0]}"
    return "Underground mention of the brand"


def _action(kind, host, shown):
    h = host or "the affected service"
    return {
        "credential": f"Bank security team: force a password reset and check MFA on {h}. Do not test the credential.",
        "code_leak": f"Revoke and rotate the {shown.get('secret', {}).get('kind', 'secret')}, then ask the repository owner to remove it and purge history.",
        "ioc": f"Investigate {h} for compromise (web shell, malware hosting) and preserve logs before cleaning.",
        "phishing": "First check it is not a defensive registration by the bank. If not, request takedown with the registrar and host, and add it to email and web blocklists.",
        "mention": "Analyst review: look for a sample or a second source before acting.",
    }[kind]


def graph_edges(leads: list[dict], scale: float = 0.35) -> list[dict]:
    """Corroborated credential and secret leaks are real ways in: add them to the attack graph."""
    out = []
    for l in leads:
        if l["status"] != "Corroborated" or not l["asset"] or l["kind"] not in ("credential", "code_leak"):
            continue
        out.append({"src": "internet", "dst": l["asset"], "key": l["id"], "q": round(scale * l["confidence"], 4),
                    "kind": "leaked_credential" if l["kind"] == "credential" else "leaked_secret",
                    "title": l["title"], "fix_title": ("Reset the leaked account and enforce MFA on " if l["kind"] == "credential"
                                                       else "Revoke and rotate the leaked key for ") + l["asset"].split(".")[0]})
    return out
