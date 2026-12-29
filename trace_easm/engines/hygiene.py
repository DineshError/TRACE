"""Email-security and certificate hygiene, from public DNS and certificate-transparency logs only.

Nothing here connects to the organisation's servers:
- SPF, DMARC, DKIM and CAA are DNS records anyone can read.
- Certificate expiry, wildcards and issuers come from the public certificate logs TRACE already searches.

Honesty rules built in:
- A record that was not queried is "not checked", never "missing".
- DKIM selectors are chosen by the sender, so "no key at the common selectors" is reported as
  not found, never as "DKIM missing".
- An expired certificate in the logs is "needs verification": the host may no longer serve HTTPS.
- TLS versions, ciphers and key strength need a connection to the server, so they are out of scope
  for passive checks and are listed as such.
"""
from __future__ import annotations

import base64
import re
from datetime import datetime, timezone

from ..models import ev

# Common DKIM selectors used by big mail providers and gateways. Looking them up is ordinary DNS.
DKIM_SELECTORS = ["default", "selector1", "selector2", "google", "k1", "k2", "s1", "s2", "mail", "dkim",
                  "smtp", "mx", "zoho", "mandrill", "pm", "sendgrid", "amazonses"]
SPF_LOOKUP_TERMS = ("include:", "a", "a:", "mx", "mx:", "ptr", "exists:", "redirect=")
EXPIRY_WARN_DAYS = 7


def _join(txt: str) -> str:
    """A long TXT record arrives as several quoted strings; DNS joins them with no space."""
    return re.sub(r'"\s*"', "", str(txt)).strip().strip('"')


def _tags(rec: str) -> dict:
    out = {}
    for part in rec.split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()
    return out


def _parse_dt(s):
    if not s:
        return None
    try:
        dt = datetime.fromisoformat(str(s).strip().replace("Z", "+00:00"))
    except ValueError:
        try:
            dt = datetime.strptime(str(s)[:10], "%Y-%m-%d")
        except ValueError:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _dkim_bits(p: str) -> int | None:
    """Rough RSA key size from the DER length of the public key in a DKIM record."""
    try:
        n = len(base64.b64decode(p + "=" * (-len(p) % 4)))
    except Exception:  # noqa: BLE001
        return None
    if n < 100:
        return None          # an ed25519 key or something we can't size: don't guess
    return 1024 if n < 200 else 2048 if n < 350 else 4096 if n > 500 else 3072


def email_security(obs: dict, seeds: list[str]) -> dict:
    """Per seed domain: SPF, DMARC, DKIM and CAA, each with a status and the record it came from."""
    mail = obs.get("mail")
    at = obs["observed_at"]
    out = {"checked": mail is not None, "domains": []}
    if mail is None:
        out["note"] = "Not checked in this scan (lab replay or quick re-check)."
        return out
    for apex in seeds:
        m = mail.get(apex)
        if m is None:
            continue
        dns = obs["dns"].get(apex) or {}
        has_mx = bool(dns.get("MX"))
        d = {"domain": apex, "has_mx": has_mx, "issues": [], "evidence": {}}
        # SPF (from the strict lookup when there is one, so a DNS error is not read as "no record")
        txt = m.get("txt", dns.get("TXT", []))
        spf = [_join(t) for t in (txt or []) if _join(t).lower().startswith("v=spf1")]
        if txt is None:
            d["spf"] = {"status": "Not checked (DNS lookup failed)", "record": None}
        elif not spf:
            d["spf"] = {"status": "Missing", "record": None}
            d["issues"].append(("spf_missing", 0.5 if has_mx else 0.35, 0.95,
                                f"No SPF record on {apex}: receiving servers cannot tell which servers may send its email",
                                ev("dns_txt", f"{apex} TXT has no v=spf1 record", at),
                                "Publish an SPF record listing the bank's mail senders and ending in -all"
                                + ("" if has_mx else " (a domain that sends no mail should publish v=spf1 -all)")))
        else:
            rec = spf[0]
            toks = rec.split()[1:]
            allm = next((t for t in reversed(toks) if t.lstrip("+-~?").lower() == "all"), None)
            q = allm[0] if allm and allm[0] in "+-~?" else ("+" if allm else None)
            lookups = sum(1 for t in toks if t.lower().lstrip("+-~?").startswith(SPF_LOOKUP_TERMS)
                          and t.lower().lstrip("+-~?") not in ("all",))
            policy = {"-": "Fail (-all)", "~": "Soft fail (~all)", "?": "Neutral (?all)", "+": "Pass all (+all)", None: "No 'all' rule"}[q]
            d["spf"] = {"status": "Strict" if q == "-" else "Weak" if q in ("~",) else "Unsafe" if q in ("+", "?", None) else "?",
                        "record": rec, "policy": policy, "lookups_top_level": lookups}
            e = ev("dns_txt", f"{apex} TXT {rec}", at)
            if len(spf) > 1:
                d["issues"].append(("spf_multiple", 0.4, 0.95, f"{apex} publishes {len(spf)} SPF records: receivers treat this as an error and SPF fails",
                                    e, "Merge them into one v=spf1 record"))
            if q == "+":
                d["issues"].append(("spf_pass_all", 0.8, 0.95, f"SPF on {apex} ends in +all: it authorises every server on the internet to send as the bank",
                                    e, "End the record with -all"))
            elif q in ("?", None):
                d["issues"].append(("spf_neutral", 0.45, 0.9, f"SPF on {apex} ends in {allm or 'no all rule'}: mail from any other server is not rejected",
                                    e, "End the record with -all"))
            elif q == "~":
                d["issues"].append(("spf_softfail", 0.2, 0.9, f"SPF on {apex} ends in ~all (soft fail): unlisted senders are only marked, so it relies on DMARC to block spoofing",
                                    e, "Move to -all once all senders are listed"))
            if lookups > 10:
                d["issues"].append(("spf_too_many_lookups", 0.4, 0.85, f"SPF on {apex} needs {lookups} DNS lookups at the top level (limit 10): receivers return an error and SPF fails",
                                    e, "Flatten or reduce include: entries"))
        d["evidence"]["spf"] = (spf or [None])[0]
        # DMARC
        draw = m.get("dmarc")
        dmarc = [_join(t) for t in (draw or []) if _join(t).lower().startswith("v=dmarc1")]
        if draw is None:
            d["dmarc"] = {"status": "Not checked (DNS lookup failed)", "record": None}
        elif not dmarc:
            d["dmarc"] = {"status": "Missing", "record": None}
            d["issues"].append(("dmarc_missing", 0.7, 0.95, f"No DMARC policy on {apex}: receivers are not told to reject email that spoofs the bank",
                                ev("dns_dmarc", f"_dmarc.{apex} TXT has no v=DMARC1 record", at),
                                "Publish _dmarc." + apex + " with p=reject (start with p=quarantine and reports if needed)"))
        else:
            rec = dmarc[0]
            t = _tags(rec)
            p, sp, pct = t.get("p", "").lower(), t.get("sp", "").lower(), t.get("pct", "100")
            e = ev("dns_dmarc", f"_dmarc.{apex} TXT {rec}", at)
            d["dmarc"] = {"status": {"reject": "Enforced", "quarantine": "Partly enforced", "none": "Monitor only"}.get(p, "Invalid"),
                          "record": rec, "policy": p or "(none set)", "subdomain_policy": sp or p, "pct": pct,
                          "reports_to": t.get("rua", "")}
            if len(dmarc) > 1:
                d["issues"].append(("dmarc_multiple", 0.5, 0.95, f"{apex} publishes {len(dmarc)} DMARC records: receivers ignore DMARC", e, "Keep one record"))
            if p == "none":
                d["issues"].append(("dmarc_none", 0.6, 0.95, f"DMARC on {apex} is p=none (monitor only): spoofed email is still delivered",
                                    e, "Move to p=quarantine, then p=reject"))
            elif p == "quarantine":
                d["issues"].append(("dmarc_quarantine", 0.25, 0.95, f"DMARC on {apex} is p=quarantine: spoofed email goes to spam instead of being rejected",
                                    e, "Move to p=reject"))
            elif p != "reject":
                d["issues"].append(("dmarc_invalid", 0.6, 0.9, f"DMARC on {apex} has no valid p= policy, so receivers ignore it", e, "Set p=reject"))
            if p in ("reject", "quarantine") and sp == "none":
                d["issues"].append(("dmarc_sp_none", 0.4, 0.95, f"DMARC on {apex} sets sp=none: subdomains of the bank can be spoofed",
                                    e, "Remove sp=none or set sp=reject"))
            try:
                if p in ("reject", "quarantine") and int(pct) < 100:
                    d["issues"].append(("dmarc_pct", 0.3, 0.95, f"DMARC on {apex} applies to only {pct}% of failing mail", e, "Set pct=100"))
            except ValueError:
                pass
        d["evidence"]["dmarc"] = (dmarc or [None])[0]
        # DKIM (selectors are private: only report what was found)
        found = []
        for sel, recs in (m.get("dkim") or {}).items():
            for r in recs:
                r = _join(r)
                if "p=" not in r:
                    continue
                pk = _tags(r).get("p", "")
                bits = _dkim_bits(pk) if pk else None
                found.append({"selector": sel, "revoked": pk == "", "bits": bits})
                if bits and bits < 2048:
                    d["issues"].append(("dkim_weak_key", 0.2, 0.8, f"DKIM key {sel}._domainkey.{apex} is about {bits}-bit RSA; 2048-bit is recommended (RFC 8301)",
                                        ev("dns_dkim", f"{sel}._domainkey.{apex} TXT {r[:90]}...", at), "Rotate to a 2048-bit key"))
        d["dkim"] = {"selectors_checked": len(m.get("dkim") or {}), "found": found,
                     "status": "Found" if any(not f["revoked"] for f in found) else "Not found at common selectors",
                     "note": None if found else "Senders choose their own selector names, so this is not proof DKIM is missing."}
        # CAA
        caa = m.get("caa")
        if caa is not None:
            d["caa"] = {"status": "Set" if caa else "Missing", "records": caa}
            if not caa:
                d["issues"].append(("caa_missing", 0.2, 0.95, f"No CAA record on {apex}: any certificate authority may issue certificates for the bank's names",
                                    ev("dns_caa", f"{apex} has no CAA record", at), "Publish CAA records naming the bank's certificate authorities"))
        # Plain dicts only: the result is stored as JSON.
        d["issues"] = [{"type": t, "severity": sv, "confidence": cf, "title": ti, "evidence": e.to_dict(), "fix": fx}
                       for t, sv, cf, ti, e, fx in d["issues"]]
        out["domains"].append(d)
    return out


def certificates(obs: dict, assets: list[dict], seeds: list[str]) -> dict:
    """Expiry, wildcards and issuers of live assets' certificates, from certificate-transparency logs."""
    at = obs["observed_at"]
    now = _parse_dt(at) or datetime.now(timezone.utc)
    certs = [c for c in obs.get("ct", []) if c.get("not_after")]
    out = {"checked": bool(certs), "hosts": [], "wildcards": [], "issuers": {}, "seeds": list(seeds),
           "not_checked": "TLS versions, cipher suites and key strength need a connection to the server; passive checks cannot see them."}
    if not certs:
        out["note"] = "Certificate validity dates were not collected in this scan."
        return out
    for c in certs:
        iss = (c.get("issuer") or "").split("O=")[-1].split(",")[0].strip() or c.get("issuer") or "unknown"
        out["issuers"][iss] = out["issuers"].get(iss, 0) + 1
    by_wc: dict[str, dict] = {}
    for c in certs:
        for w in c.get("wildcards", []):
            base = w[2:]
            if any(base == s or base.endswith("." + s) for s in seeds):
                end = _parse_dt(c["not_after"])
                cur = by_wc.setdefault(base, {"name": w, "certs": 0, "latest_until": None, "id": c["id"]})
                cur["certs"] += 1
                if end and (cur["latest_until"] is None or end > cur["latest_until"]):
                    cur["latest_until"], cur["id"] = end, c["id"]
    for base, w in sorted(by_wc.items()):
        if w["latest_until"] and w["latest_until"] > now:
            out["wildcards"].append({"name": w["name"], "certificates": w["certs"], "valid_until": w["latest_until"].date().isoformat(), "id": w["id"]})
    for a in assets:
        h = a["host"]
        parent = h.split(".", 1)[1] if "." in h else ""
        cov = [c for c in certs if h in c.get("sans", []) or ("*." + parent) in c.get("wildcards", [])]
        if not cov:
            continue
        best = max(cov, key=lambda c: _parse_dt(c["not_after"]) or now)
        end = _parse_dt(best["not_after"])
        if not end:
            continue
        days = (end - now).days
        out["hosts"].append({"host": h, "valid_until": end.date().isoformat(), "days_left": days, "certificate": best["id"],
                             "issuer": best.get("issuer", ""), "via_wildcard": ("*." + parent) in best.get("wildcards", [])})
    return out


def exposures(email: dict, certs: dict, obs: dict) -> list[dict]:
    at = obs["observed_at"]
    out = []
    for d in email.get("domains", []):
        for i in d["issues"]:
            typ = i["type"]
            out.append({"key": f"{typ}@{d['domain']}", "type": typ, "host": d["domain"], "severity": i["severity"],
                        "exploitability": 0.6 if typ.startswith(("dmarc", "spf")) else 0.2,
                        "title": i["title"], "confidence": i["confidence"], "fix": i["fix"], "domain_level": True,
                        "evidence": [i["evidence"]]})
    # Certificate dates from public logs are summarised per domain, never raised host by host:
    # CDNs such as Cloudflare issue and renew short-lived edge certificates themselves, renewals can be
    # logged under other names, and log data for large domains can be incomplete. So an expired or
    # expiring certificate in the logs is a lead to verify, not a finding about one host.
    def _apex(h):
        return next((s for s in sorted(certs.get("seeds") or [], key=len, reverse=True) if h == s or h.endswith("." + s)),
                    ".".join(h.split(".")[-2:]))
    groups: dict[tuple, list] = {}
    for hrec in certs.get("hosts", []):
        days = hrec["days_left"]
        kind = "cert_no_valid" if days < 0 else "cert_expiring" if days <= EXPIRY_WARN_DAYS else None
        if kind:
            groups.setdefault((kind, _apex(hrec["host"])), []).append(hrec)
    for (kind, apex), recs in sorted(groups.items()):
        recs.sort(key=lambda x: x["days_left"])
        ev_ = [ev("certificate_transparency", f"Certificate {x['certificate']} covers {x['host']}; valid until {x['valid_until']}", at).to_dict()
               for x in recs[:5]]
        n = len(recs)
        if kind == "cert_no_valid":
            title = (f"{n} live host{'s' if n != 1 else ''} under {apex} {'have' if n != 1 else 'has'} no currently valid certificate in the public logs "
                     f"(needs verification: a CDN edge certificate, incomplete log data or no HTTPS can explain this)")
        else:
            title = (f"{n} host{'s' if n != 1 else ''} under {apex}: the newest logged certificate expires within {EXPIRY_WARN_DAYS} days "
                     f"(needs verification: renewals are often logged shortly before expiry)")
        out.append({"key": f"{kind}@{apex}", "type": kind, "host": apex, "severity": 0.15, "exploitability": 0.1,
                    "title": title, "confidence": 0.4, "domain_level": True, "evidence": ev_,
                    "hosts": [x["host"] for x in recs],
                    "fix": "Check a few of these hosts in a browser or with the bank's certificate inventory; renew or retire any that are really expired"})
    for w in certs.get("wildcards", []):
        base = w["name"][2:]
        e = ev("certificate_transparency", f"Certificate {w['id']} covers {w['name']}; valid until {w['valid_until']}", at).to_dict()
        out.append({"key": f"cert_wildcard@{base}", "type": "cert_wildcard", "host": base, "severity": 0.2, "exploitability": 0.1,
                    "title": f"Wildcard certificate {w['name']} in use: one stolen private key could impersonate every name under {base}",
                    "confidence": 0.9, "fix": "Prefer per-service certificates for sensitive hosts; protect the wildcard key in an HSM",
                    "domain_level": True, "evidence": [e]})
    return out
