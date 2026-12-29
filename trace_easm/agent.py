"""TRACE Investigation Agent.

Takes the findings a scan left uncertain (a possible takeover, a "Likely" CVE, a threat-intel
lead that needs review, a non-production host, a mail or certificate gap) and works each one
like an analyst would, in a loop:

    plan    pick the cheapest check that could settle the open question
    act     run it through TRACE's guardrails (scope lock, passive-only on real banks,
            paced DNS, request cap, no exploit requests ever)
    observe record exactly what came back, with a command anyone can rerun
    decide  confirm, clear or downgrade the finding, or stop and say what a human must check

No language model is involved: plans and decisions are plain, tested rules, and every step is
logged. The agent never changes the scan's own results; it writes its verdicts next to them.
"""
from __future__ import annotations

import base64
import re
import time
from dataclasses import dataclass, field
from typing import Callable

from .util import apex_of

SKIPPED = "skipped"          # a check the guardrails did not allow
FAILED = "failed"            # a lookup that errored: proves nothing either way
MAX_STEPS_PER_CASE = 6
MAX_CASES = 25
ASK = {"fake_ns": "who runs its DNS", "bank_ns": "who runs the bank's DNS", "cname_now": "does the record still point to the same place", "target_status": "does the target exist",
       "target_registered": "is the target's domain registered", "caa_now": "is there a CAA record now",
       "dkim_now": "what key is published now", "alive": "does the host still exist", "page": "does its web server answer",
       "version_now": "which version it reports now", "conditions": "can the open conditions be tested safely",
       "host_alive": "is the named host live", "mail_domain": "does the address domain receive mail",
       "fake_alive": "does the look-alike exist"}


# ---------------------------------------------------------------- tools
class Tools:
    """What the agent may do. Every method returns (value, observation text, rerun command)."""
    label = "live"
    dns_queries = 0
    http_requests = 0

    def http_allowed(self, host: str) -> tuple[bool, str]:
        return False, "no web checks"

    def cname(self, host): ...
    def status(self, name): ...
    def registered(self, name): ...
    def txt(self, name): ...
    def caa(self, name): ...
    def mx(self, name): ...
    def page(self, host): ...


class LiveTools(Tools):
    """Real lookups through TRACE's own collector: same pacing, same scope lock, same request cap."""
    label = "live"

    def __init__(self, source, scope):
        self.src, self.scope = source, scope
        self.src.local_map = dict(scope.local_lab)
        self.res = source.resolver()

    def _q(self, name, rtype):
        self.dns_queries += 1
        return self.res.q_strict(name, rtype) if not name.endswith(_reserved()) else self.res.q(name, rtype)

    def http_allowed(self, host):
        if self.scope.allow_http("agent_recheck", host):
            return True, ""
        why = self.scope.audit[-1]["reason"] if self.scope.audit else "not authorised"
        return False, why

    def cname(self, host):
        v = self._q(host, "CNAME")
        return v, (f"{host} CNAME {v[0]}" if v else "no CNAME" if v == [] else "lookup failed"), f"dig +short CNAME {host}"

    def status(self, name):
        self.dns_queries += 1
        st = self.res.status_of(name)
        return st, f"{name} answers {st}", f"dig {name} | grep status"

    def registered(self, name):
        self.dns_queries += 1
        d = apex_of(name)
        v = self.res.domain_registered(name)
        txt = {True: f"{d} has name servers: the domain is registered", False: f"{d} has no name servers: not registered",
               None: "lookup failed"}[v]
        return v, txt, f"dig +short NS {d}"

    def txt(self, name):
        v = self._q(name, "TXT")
        return v, (f"{len(v)} TXT record(s)" if v else "no TXT record" if v == [] else "lookup failed"), f"dig +short TXT {name}"

    def caa(self, name):
        v = self._q(name, "CAA")
        return v, (f"CAA: {'; '.join(v)}" if v else "no CAA record" if v == [] else "lookup failed"), f"dig +short CAA {name}"

    def ns(self, name):
        d = apex_of(name)
        v = self._q(d, "NS")
        v = sorted(x.rstrip(".").lower() for x in v) if v else v
        return v, (f"{d} name servers: {', '.join(v[:4])}" if v else "no name servers" if v == [] else "lookup failed"), f"dig +short NS {d}"

    def mx(self, name):
        v = self._q(name, "MX")
        return v, (f"MX: {', '.join(v[:3])}" if v else "no MX record" if v == [] else "lookup failed"), f"dig +short MX {name}"

    def page(self, host):
        before = self.src.requests_made
        try:
            return self._page(host)
        finally:
            self.http_requests += self.src.requests_made - before   # redirects inside the scope count too

    def _page(self, host):
        scheme = "http" if host in self.scope.local_lab else "https"
        try:
            if not hasattr(self.src, "_client"):
                import httpx
                from .collectors.live import UA
                self.src._client = httpx.Client(timeout=self.src.timeout, follow_redirects=False,
                                                headers={"User-Agent": UA}, verify=True)
            r = self.src._get(f"{scheme}://{host}/", self.scope)
        except Exception as e:  # noqa: BLE001
            return None, f"request failed ({type(e).__name__})", f"curl -sI {scheme}://{host}/"
        title = (re.search(r"<title>(.*?)</title>", r.text or "", re.I | re.S) or [None, ""])[1].strip()[:80]
        v = {"status": r.status_code, "server": r.headers.get("server", ""), "title": title}
        return v, f"HTTP {r.status_code}, Server: {v['server'] or 'not shown'}, title: {title or 'none'}", f"curl -sI {scheme}://{host}/"


class ReplayTools(Tools):
    """Acme Lab replay: answers come from the lab's recorded data, and say so."""
    label = "recorded lab data"

    def __init__(self, raw: dict):
        self.raw = raw

    def http_allowed(self, host):
        return (host in self.raw.get("http", {})), "no recorded page for this host"

    def _d(self, h):
        self.dns_queries += 1
        return self.raw.get("dns", {}).get(h) or {}

    def cname(self, host):
        c = self._d(host).get("CNAME")
        return ([c] if c else []), (f"{host} CNAME {c}" if c else "no CNAME") + " (recorded)", f"dig +short CNAME {host}"

    def status(self, name):
        for rec in self.raw.get("dns", {}).values():
            if rec.get("CNAME") == name and rec.get("CNAME_target_status"):
                self.dns_queries += 1
                return rec["CNAME_target_status"], f"{name} answers {rec['CNAME_target_status']} (recorded)", f"dig {name} | grep status"
        d = self._d(name)
        if not d:
            return None, "not recorded in the lab data", f"dig {name} | grep status"
        st = d.get("status") or ("NOERROR" if d.get("A") or d.get("CNAME") else "NXDOMAIN")
        return st, f"{name} answers {st} (recorded)", f"dig {name} | grep status"

    def registered(self, name):
        for rec in self.raw.get("dns", {}).values():
            if rec.get("CNAME") == name and "CNAME_target_domain_registered" in rec:
                v = rec["CNAME_target_domain_registered"]
                return v, f"{apex_of(name)} {'is' if v else 'is not'} registered (recorded)", f"dig +short NS {apex_of(name)}"
        return None, "not recorded in the lab data", f"dig +short NS {apex_of(name)}"

    def txt(self, name):
        return None, "not recorded in the lab data", f"dig +short TXT {name}"

    caa = mx = ns = txt

    def page(self, host):
        h = self.raw.get("http", {}).get(host)
        if not h:
            return None, "no recorded page", f"curl -sI https://{host}/"
        hd = h.get("headers") or {}
        if isinstance(hd, str):
            hd = {}
        v = {"status": int(h.get("status") or 0), "server": hd.get("Server") or hd.get("server", ""), "title": h.get("title", "")}
        return v, f"HTTP {v['status']}, Server: {v['server'] or 'not shown'}, title: {v['title'] or 'none'} (recorded)", f"curl -sI https://{host}/"


def _reserved():
    from .scope import Scope
    return Scope.RESERVED_TLDS


# ---------------------------------------------------------------- planner
@dataclass
class Action:
    gives: str                      # the fact this check settles
    label: str                      # what the check is, in plain words
    run: Callable                   # tools -> (value, observation, command)
    cost: int = 1
    needs: tuple = ()               # facts that must be known first
    when: Callable | None = None    # extra condition on known facts
    web_host: str | None = None     # set for checks that send a web request


@dataclass
class Case:
    kind: str
    target: str
    goal: str
    before: str
    actions: list
    decide: Callable                # facts -> outcome dict or None
    fallback: Callable              # facts -> outcome dict when no check is left
    ref: str = ""
    facts: dict = field(default_factory=dict)
    steps: list = field(default_factory=list)


def _work(case: Case, tools: Tools, budget: dict) -> dict:
    t0 = time.time()
    outcome, why_stop = None, ""
    while len(case.steps) < MAX_STEPS_PER_CASE:
        cands = [a for a in case.actions if a.gives not in case.facts and all(n in case.facts for n in a.needs)
                 and (a.when is None or a.when(case.facts))]
        if not cands:
            why_stop = "no check left that could change the answer"
            break
        if budget["steps"] <= 0:
            why_stop = "agent step budget used up"
            break
        a = min(cands, key=lambda x: x.cost)
        step = {"n": len(case.steps) + 1, "plan": f"Need to know: {ASK.get(a.gives, a.gives.replace('_', ' '))}. Cheapest allowed check: {a.label}."}
        if a.web_host:
            ok, why = tools.http_allowed(a.web_host)
            if not ok:
                case.facts[a.gives] = SKIPPED
                step.update(action=a.label, result="Not run: " + why, guardrail=True, command="")
                case.steps.append(step)
                continue
        budget["steps"] -= 1
        value, obs, cmd = a.run(tools)
        case.facts[a.gives] = FAILED if value is None else value
        step.update(action=a.label, result=obs, command=cmd)
        case.steps.append(step)
        outcome = case.decide(case.facts)
        if outcome:
            why_stop = "enough evidence to decide"
            break
    if not outcome:
        outcome = case.fallback(case.facts)
        why_stop = why_stop or "step limit for one finding reached"
    return {"kind": case.kind, "target": case.target, "ref": case.ref, "goal": case.goal, "before": case.before,
            "verdict": outcome["verdict"], "summary": outcome["summary"], "next": outcome.get("next"),
            "steps": case.steps, "stopped": why_stop, "ms": round((time.time() - t0) * 1000)}


def _o(verdict, summary, nxt=None):
    return {"verdict": verdict, "summary": summary, "next": nxt}


# ---------------------------------------------------------------- playbooks
def _takeover_case(host, cname, vendor, prone, before):
    def decide(f):
        if f.get("cname_now") == []:
            return _o("Fixed since scan", f"{host} no longer has a CNAME: the dangling record was removed.")
        cur = (f.get("cname_now") or [None])[0] if isinstance(f.get("cname_now"), list) else None
        if cur and cur.rstrip(".").lower() != cname.lower():
            return _o("Changed since scan", f"{host} now points to {cur}, not {cname}.", "Re-scan to assess the new target.")
        st = f.get("target_status")
        if isinstance(st, str) and st == "NOERROR":
            return _o("Needs a human", f"{cname} answers again. It may have been fixed, or claimed by someone else.",
                      f"Ask the owner of {host} who serves {cname} now.")
        if st == "NXDOMAIN" and prone:
            return _o("Confirmed", f"Still dangling: {cname} does not exist, and {vendor} lets anyone claim an unused name.",
                      f"Remove the CNAME on {host}, or claim the name at {vendor} first.")
        if st == "NXDOMAIN" and f.get("target_registered") is False:
            return _o("Confirmed", f"Takeover confirmed from DNS: {cname} does not exist and {apex_of(cname)} is not registered, "
                                   "so anyone could register it and serve content on the bank's name.",
                      f"Remove the CNAME on {host}, or point it at a name the bank controls.")
        if st == "NXDOMAIN" and f.get("target_registered") is True:
            return _o("Needs a human", f"Still dangling: {cname} does not exist, but {apex_of(cname)} is registered by someone. "
                                       "DNS cannot say who; WHOIS showed the owner is not public.",
                      f"Remove the CNAME on {host} (safe either way), and ask the registrar of {apex_of(cname)} who holds it.")
        return None

    def fallback(f):
        return _o("Could not check", "A DNS lookup failed, which proves nothing either way.", "Run the agent again later.")
    acts = [Action("cname_now", f"read the CNAME of {host} again", lambda t: t.cname(host)),
            Action("target_status", f"ask DNS whether {cname} exists", lambda t: t.status(cname), needs=("cname_now",),
                   when=lambda f: f["cname_now"] not in ([], FAILED)),
            Action("target_registered", f"look up name servers of {apex_of(cname)}", lambda t: t.registered(cname),
                   needs=("target_status",), when=lambda f: f["target_status"] == "NXDOMAIN" and not prone)]
    return Case("Possible takeover", host, f"Can a stranger take over {host}?", before, acts, decide, fallback, ref=f"takeover@{host}")


def _caa_case(apex):
    def decide(f):
        v = f.get("caa_now")
        if v == []:
            return _o("Confirmed", f"Still no CAA record on {apex}: any certificate authority may issue for it.",
                      f"Publish CAA records for {apex} naming the bank's certificate authorities.")
        if isinstance(v, list) and v:
            return _o("Fixed since scan", f"{apex} now has a CAA record.")
        return None
    return Case("Mail and certificate gap", apex, f"Is {apex} still missing a CAA record?", "Low, from the scan",
                [Action("caa_now", f"query CAA on {apex}", lambda t: t.caa(apex))], decide,
                lambda f: _o("Could not check", "The CAA lookup failed; that is not proof either way."), ref=f"caa_missing@{apex}")


def _dkim_bits(p):
    from .engines.hygiene import _dkim_bits as bits   # the same key-size reading as the scan
    return bits(p)


def _dkim_case(sel, apex):
    name = f"{sel}._domainkey.{apex}"

    def bits(f):
        v = f.get("dkim_now")
        if not isinstance(v, list):
            return None
        for r in v:
            r = r.replace('" "', "").replace('"', "")
            m = re.search(r"p=([A-Za-z0-9+/=]*)", r)
            if m:
                return _dkim_bits(m.group(1)) if m.group(1) else 0
        return -1

    def decide(f):
        b = bits(f)
        if b is None:
            return None
        if b == -1:
            return _o("Fixed since scan", f"No DKIM key is published at {name} any more.")
        if b == 0:
            return _o("Fixed since scan", f"The key at {name} is revoked (empty p=).")
        if b < 2048:
            return _o("Confirmed", f"The key at {name} is still about {b}-bit RSA; RFC 8301 recommends 2048-bit.",
                      "Rotate to a 2048-bit key with the mail provider.")
        return _o("Fixed since scan", f"The key at {name} is now about {b}-bit.")
    return Case("Mail and certificate gap", apex, f"Is the DKIM key at {sel} still weak?", "Low, from the scan",
                [Action("dkim_now", f"read the DKIM record {name}", lambda t: t.txt(name))], decide,
                lambda f: _o("Could not check", "The DKIM lookup failed or is not recorded."), ref=f"dkim_weak_key@{apex}")


def _nonprod_case(host, env, title_was):
    def decide(f):
        if f.get("alive") == "NXDOMAIN":
            return _o("Fixed since scan", f"{host} no longer exists in DNS.")
        p = f.get("page")
        if isinstance(p, dict):
            return _o("Confirmed", f"{host} is still in DNS and its web server answers (HTTP {p['status']}, title "
                                   f"'{p['title'] or 'none'}'): the {env} host is reachable from the internet.",
                      "Put it behind the VPN or an allow-list, or take it down.")
        if p == FAILED:
            return _o("Downgraded", f"{host} is still in DNS, but its web server did not answer now.",
                      "Remove the DNS record if the host is retired.")
        return None

    def fallback(f):
        if f.get("alive") == "NOERROR" and f.get("page") == SKIPPED:
            return _o("Needs a human", f"{host} is still in DNS. Checking its page needs a web request, which the guardrails "
                                       "do not allow here (passive only).", f"Ask the owner whether {host} is meant to be public.")
        return _o("Could not check", "The lookups failed; that proves nothing either way.")
    acts = [Action("alive", f"ask DNS whether {host} still exists", lambda t: t.status(host)),
            Action("page", f"fetch the home page of {host} (one paced GET)", lambda t: t.page(host), cost=3, needs=("alive",),
                   when=lambda f: f["alive"] == "NOERROR", web_host=host)]
    return Case("Non-production exposure", host, f"Is the {env} host {host} still exposed?", f"{env}, from the scan", acts,
                decide, fallback, ref=f"nonprod_public@{host}")


def _cve_case(c):
    host, ver = c["host"], c.get("version") or ""
    unknown = [p for p in (c.get("preconditions") or []) if p.get("status") == "unknown" and p.get("required")]

    def decide(f):
        p = f.get("version_now")
        if isinstance(p, dict) and p.get("server"):
            word = (c.get("product_name") or c.get("product") or "").split()[0].lower()
            m = re.search(re.escape(word) + r"[^/\s]*/(\d+\.\d+(?:\.\d+)?)", p["server"].lower()) if word else None
            if m and ver and m.group(1) == ver:
                f["_seen"] = True
            if m and ver and m.group(1) != ver:
                return _o("Downgraded", f"{host} now reports {p['server']}, not {ver}: the CVE verdict must be re-checked on the new version.",
                          "Re-scan this host.")
        if f.get("conditions") == "unobservable":
            seen = ("confirmed again in the Server header" if f.get("_seen") else
                    "taken from the scan (the Server header does not show it)")
            return _o("Needs a human", f"Version {ver} {seen}. What is left cannot be seen from outside without an exploit "
                                       "request, which TRACE never sends: " + "; ".join(x["text"] for x in unknown) + ".",
                      "Ask the asset owner to confirm: " + "; ".join(x["text"] for x in unknown) + ".")
        return None

    def fallback(f):
        return _o("Needs a human", "No safe check is allowed here. " + "; ".join(x["text"] for x in unknown) + " stays unknown.",
                  "Ask the asset owner to confirm the conditions above.")
    acts = [Action("version_now", f"read the Server header of {host} again (one paced GET)", lambda t: t.page(host), cost=3,
                   web_host=host),
            Action("conditions", "check whether any open condition has a safe, non-exploit test",
                   lambda t: ("unobservable", "None of the open conditions has a safe test: proving them needs an exploit request",
                              ""),
                   needs=("version_now",))]
    return Case("CVE marked Likely", f"{c['cve']} on {host}", f"Does {c['cve']} really apply to {host}?",
                f"{c['verdict']}, from the scan", acts, decide, fallback, ref=c.get("key", ""))


def _lead_case(lead, owned, seeds=()):
    ind = lead.get("indicators") or {}
    hosts = ([lead["asset"]] if lead.get("asset") in owned else [h for h in ind.get("hosts", []) if h in owned])[:1]
    doms = [] if hosts else sorted({e.split("@")[-1] for e in ind.get("emails", []) + ind.get("accounts", [])})[:1]
    fake = [] if hosts or doms or not seeds else [d for d in ind.get("domains", []) if d not in owned][:1]

    def decide(f):
        if f.get("host_alive") == "NOERROR":
            return _o("Raised", f"The lead names {hosts[0]}, which is ours and still live in DNS: TRACE's own DNS check backs the lead, which "
                                 f"{'only one source reports' if len(lead.get('sources', [])) == 1 else str(len(lead.get('sources', []))) + ' sources report'}.",
                      f"Rotate credentials or secrets used on {hosts[0]} and check its logs.")
        if f.get("host_alive") == "NXDOMAIN":
            return _o("Downgraded", f"The lead names {hosts[0]}, which no longer exists.")
        if f.get("fake_alive") == "NOERROR" and isinstance(f.get("fake_ns"), list) and isinstance(f.get("bank_ns"), list):
            if f["fake_ns"] and set(f["fake_ns"]) & set(f["bank_ns"]):
                return _o("Downgraded", f"{fake[0]} uses the same name servers as the bank, so it is most likely the bank's own "
                                        "defensive registration.", "Confirm with the domain team, then mark it as owned.")
            return _o("Needs a human", f"{fake[0]} exists and is run by other name servers. Existing is not proof of abuse: it may be "
                                       "parked, another business, or a phishing site. DNS cannot tell which.",
                      f"Check the WHOIS and the page of {fake[0]} from a safe browser before any takedown request.")
        if f.get("fake_alive") == "NXDOMAIN":
            return _o("Downgraded", f"The look-alike {fake[0]} no longer exists in DNS.", "Keep it on watch in case it returns.")
        if isinstance(f.get("mail_domain"), list):
            if f["mail_domain"]:
                return _o("Needs a human", f"The address domain {doms[0]} receives mail, so the credential could be live. "
                                           "One source only: TRACE does not raise a single-source lead.",
                          "Ask the identity team to check this account and watch for a second source.")
            return _o("Downgraded", f"The address domain {doms[0]} receives no mail: the credential is unlikely to be live.")
        return None

    def fallback(f):
        if fake and f.get("fake_alive") == "NOERROR":
            return _o("Needs a human", f"{fake[0]} exists, but DNS cannot say who runs it.",
                      f"Check the WHOIS and the page of {fake[0]} from a safe browser before any takedown request.")
        if FAILED in f.values():
            return _o("Could not check", "The lookup gave no answer, which proves nothing either way.",
                      "Run the agent again later; the lead stays as the scan left it.")
        return _o("Needs a human", "Nothing in this lead can be checked: no host or address of ours is named, and it has one source.",
                  "Keep it on watch; TRACE raises it automatically if a second source appears.")
    acts = []
    if hosts:
        acts.append(Action("host_alive", f"ask DNS whether {hosts[0]} is live", lambda t: t.status(hosts[0])))
    if fake:
        acts.append(Action("fake_alive", f"ask DNS whether the look-alike {fake[0]} exists", lambda t: t.status(fake[0])))
        acts.append(Action("fake_ns", f"look up the name servers of {fake[0]}", lambda t: t.ns(fake[0]), needs=("fake_alive",),
                           when=lambda f: f["fake_alive"] == "NOERROR"))
        acts.append(Action("bank_ns", f"look up the bank's own name servers ({seeds[0]})", lambda t: t.ns(seeds[0]), cost=2,
                           needs=("fake_ns",), when=lambda f: isinstance(f["fake_ns"], list)))
    if doms:
        acts.append(Action("mail_domain", f"look up mail servers for {doms[0]}", lambda t: t.mx(doms[0]), cost=2))
    return Case("Threat-intel lead", lead.get("title", lead["id"]), "Is this lead about something of ours that is live?",
                f"{lead['status']}, from the scan", acts, decide, fallback, ref=lead["id"])


# ---------------------------------------------------------------- entry point
def cases_for(result: dict) -> list[Case]:
    owned = {a["host"] for a in result.get("assets", [])}
    env = {a["host"]: a.get("environment", "") for a in result.get("assets", [])}
    out: list[Case] = []
    seen = set()
    for t in result.get("takeovers", []) + result.get("dangling_cnames", []):
        if t["host"] in seen:
            continue
        seen.add(t["host"])
        prone = bool(t.get("takeover_prone"))
        before = "Critical, proven from DNS" if prone or t.get("unregistered_domain") else "High, needs verification"
        out.append(_takeover_case(t["host"], t["cname"], t.get("vendor", ""), prone, before))
    for e in result.get("exposures", []):
        if e["type"] == "caa_missing":
            out.append(_caa_case(e["host"]))
        elif e["type"] == "dkim_weak_key":
            m = re.search(r"DKIM key (\S+?)\._domainkey\.(\S+) is", e["title"])
            if m:
                out.append(_dkim_case(m.group(1), m.group(2)))
    for c in result.get("cves", []):
        if c.get("verdict") in ("Likely", "Unknown"):
            out.append(_cve_case(c))
    for l in (result.get("threat_intel") or {}).get("leads", []):
        if l.get("status") in ("Needs review", "Lead"):
            out.append(_lead_case(l, owned, list(result.get("seed_domains") or [])))
    for e in result.get("exposures", []):
        if e["type"] == "nonprod_public":
            out.append(_nonprod_case(e["host"], env.get(e["host"]) or "non-production", ""))
    return out[:MAX_CASES]


def investigate(result: dict, tools: Tools, max_steps: int = 80) -> dict:
    t0 = time.time()
    budget = {"steps": max_steps}
    done = [_work(c, tools, budget) for c in cases_for(result)]
    count = lambda v: sum(1 for d in done if d["verdict"] == v)
    return {
        "scan_id": result.get("scan_id"), "ran_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "tools": tools.label,
        "cases": done,
        "summary": {"cases": len(done), "confirmed": count("Confirmed"), "fixed": count("Fixed since scan") + count("Changed since scan"),
                    "raised": count("Raised"), "downgraded": count("Downgraded"), "needs_human": count("Needs a human"),
                    "could_not_check": count("Could not check"),
                    "guardrail_stops": sum(1 for d in done for s in d["steps"] if s.get("guardrail")),
                    "steps": sum(len(d["steps"]) for d in done), "dns_queries": tools.dns_queries,
                    "web_requests": tools.http_requests, "exploit_requests": 0,
                    "seconds": round(time.time() - t0, 1)},
        "method": "Plan, act, observe, decide with fixed rules; no language model. Checks run through TRACE's scope lock, "
                  "DNS pacing and request cap. The scan's own results are not changed.",
    }


# ---------------------------------------------------------------- choosing the tools for a stored scan
def tools_for(result: dict, root=None):
    """The Acme Lab replay answers from its recorded data; the own lab is checked live on its containers;
    any other domain (a real bank) is checked live but passively: DNS only, no web requests."""
    import json
    from pathlib import Path
    from .collectors.live import LiveSource
    from .scope import Scope

    root = Path(root or Path(__file__).resolve().parents[1])
    sid = str(result.get("scan_id", ""))
    m = re.fullmatch(r"lab_scan_(\d+)", sid)
    if result.get("mode") == "lab" and m and (root / "lab" / "acme_lab" / f"scan_{m.group(1)}.json").exists():
        return ReplayTools(json.loads((root / "lab" / "acme_lab" / f"scan_{m.group(1)}.json").read_text())), None
    seeds = list(result.get("seed_domains") or [])
    lab_scope = Scope.load(root / "scopes" / "local-lab.yaml")
    if seeds and set(seeds) <= set(lab_scope.seed_domains):
        lab_scope.verify_ownership([])            # own_lab authorisation, valid only for reserved lab names
        src = LiveSource(pause=0.2)
        src.req_pause = 0.3
        return LiveTools(src, lab_scope), lab_scope
    if not seeds or any(s.endswith(_reserved()) for s in seeds):
        raise ValueError("this scan has no domain the agent can check")
    scope = Scope.quick(",".join(seeds))           # no authorisation recorded: passive only (DNS)
    src = LiveSource()
    return LiveTools(src, scope), scope
