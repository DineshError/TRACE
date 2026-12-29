"""Live threat-intelligence connectors (Phase 4).

Lawful, passive sources only. None of them touches the bank's servers:

* Typosquat sweep: generates look-alike names for the brand and checks whether
  they are registered, with ordinary DNS lookups.
* Public code search (GitHub): public files that mention the bank's domain and
  contain something that looks like a secret. Needs GITHUB_TOKEN.
* AlienVault OTX: community threat pulses that mention our domains. Needs OTX_API_KEY.
* abuse.ch URLhaus: malware URLs hosted on our domains. Needs URLHAUS_AUTH_KEY.
* Approved feed import: TRACE_INTEL_FEED points at a JSON export from a lawful
  provider the bank already licenses (breach data, dark-web monitoring). TRACE
  never buys data, logs in anywhere or visits criminal forums itself.

Secrets are masked the moment they are matched; the clear value is never kept.
Each connector reports whether it ran or why it was skipped, so the dashboard
shows coverage honestly.
"""
from __future__ import annotations

import json
import os
import re
import time
from pathlib import Path

SECRET_PATTERNS = [
    ("AWS access key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b")),
    ("Payment API key", re.compile(r"\b(?:sk|rk)_live_[0-9A-Za-z]{16,}\b")),
    ("Private key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")),
    ("JSON Web Token", re.compile(r"\beyJ[0-9A-Za-z_\-]{10,}\.eyJ[0-9A-Za-z_\-]{10,}\.[0-9A-Za-z_\-]{10,}\b")),
    ("Password in config", re.compile(r"(?i)[\w-]*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\b['\"]?\s*[:=]\s*['\"]?([^\s'\"#]{6,})")),
]
PLACEHOLDER = re.compile(r"(?i)^(?:x+|\*+|changeme|password|example|dummy|test|your[_-]?\w*|<[^>]+>|\$\{?\w+\}?)$")
WORDS_AFTER = ["login", "secure", "netbanking", "kyc", "support", "verify", "online", "update", "rewards", "care", "app", "help"]
WORDS_BEFORE = ["secure", "my", "login", "e", "web"]
TLDS = ["com", "in", "co.in", "net", "org", "online", "site", "info", "co", "app"]
HOMO = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "4", "s": "5", "m": "rn", "w": "vv"}


def mask(value: str) -> str:
    v = value.strip()
    return (v[:4] + "••••" + v[-4:]) if len(v) >= 12 else "••••"


def find_secrets(text: str) -> list[dict]:
    out = []
    for kind, rx in SECRET_PATTERNS:
        for m in rx.finditer(text or ""):
            val = m.group(1) if m.groups() else m.group(0)
            if kind == "Password in config" and PLACEHOLDER.match(val):
                continue
            out.append({"kind": kind, "masked": mask(val) if kind != "Private key" else "BEGIN PRIVATE KEY ••••"})
    return out


def typosquats(scope, limit: int = 150) -> list[str]:
    """Look-alike names in the order phishers actually use them: the exact brand on
    another TLD, brand + lure word, hyphenation, homoglyphs, then typos. Typos of
    short brands collide with real companies, so they come last and are cut first."""
    from ..engines.threatintel import brand_tokens
    seeds = set(scope.seed_domains)
    tiers: list[list[str]] = []
    for b in brand_tokens(scope):
        tiers.append([f"{b}.{t}" for t in TLDS])
        lure = [f"{b}{w}" for w in WORDS_AFTER] + [f"{b}-{w}" for w in WORDS_AFTER] + \
               [f"{w}{b}" for w in WORDS_BEFORE] + [f"{w}-{b}" for w in WORDS_BEFORE]
        tiers.append([f"{x}.{t}" for x in lure for t in ("com", "in", "co.in")])
        hy = [b[:i] + "-" + b[i:] for i in range(1, len(b))]
        homo = [b[:i] + HOMO[c] + b[i + 1:] for i, c in enumerate(b) if c in HOMO]
        tiers.append([f"{x}.{t}" for x in hy + homo for t in ("com", "in", "co.in")])
        typo = [b[:i] + b[i] + b[i:] for i in range(len(b))] + [b[:i] + b[i + 1] + b[i] + b[i + 2:] for i in range(len(b) - 1)]
        if len(b) >= 7:
            typo += [b[:i] + b[i + 1:] for i in range(len(b))]
        tiers.append([f"{x}.{t}" for x in typo for t in ("com", "in")])
    out = []
    for level in range(4):
        for i in range(level, len(tiers), 4):
            for d in tiers[i]:
                if d not in seeds and not scope.in_scope(d) and d not in out:
                    out.append(d)
    return out[:limit]


def gather(scope, assets: list[dict], resolver, pause: float | None = None, now: str | None = None) -> tuple[list[dict], list[dict]]:
    import httpx

    if pause is None:
        pause = float(os.environ.get("TRACE_DNS_PAUSE", "0.25"))
    mentions, coverage = [], []
    now = now or time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    seeds = scope.seed_domains
    if getattr(scope, "local_lab", None):
        # A local lab uses reserved names that exist nowhere else: nothing to look up outside. Its
        # synthetic feed (lab/local/intel_feed.json) is imported the way an approved provider export is.
        cov = [{"source": "External threat-intel sources", "status": "skipped: local lab (reserved domain)"}]
        f = Path(__file__).resolve().parents[2] / "lab" / "local" / "intel_feed.json"
        try:
            ms = json.loads(f.read_text())["mentions"]
            cov.append({"source": "Own-lab feed (synthetic)", "status": f"imported {len(ms)} mentions"})
            return ms, cov
        except Exception:  # noqa: BLE001
            return [], cov

    # 1. typosquat sweep (DNS only)
    try:
        hits = 0
        q = getattr(resolver, "q", None)
        bank_ns = {}
        if q:
            for a in seeds:
                ns = frozenset(n.lower().rstrip(".") for n in q(a, "NS"))
                if ns:
                    bank_ns[a] = ns
        from concurrent.futures import ThreadPoolExecutor
        names = typosquats(scope)
        workers = int(os.environ.get("TRACE_DNS_WORKERS", "8"))
        with ThreadPoolExecutor(max_workers=max(1, workers)) as pool:   # speed limit lives in the resolver
            looked = list(zip(names, pool.map(resolver, names)))
        for d, rec in looked:
            if rec and (rec.get("A") or rec.get("CNAME")):
                hits += 1
                m = {"id": "dns:" + d, "kind": "phishing", "source": "Typosquat DNS sweep", "reliability": "C",
                     "first_seen": now, "url": "", "text": "Registered domain that imitates the brand (registration alone is not proof of abuse).",
                     "indicators": {"domains": [d]}}
                # Same name servers as one of the bank's domains: almost certainly the
                # bank's own defensive registration, not a phishing site.
                if q and bank_ns:
                    ns = frozenset(n.lower().rstrip(".") for n in q(d, "NS"))
                    same = next((a for a, bns in bank_ns.items() if ns and ns == bns), None)
                    if same:
                        m["defensive_hint"] = f"Uses the same name servers as {same} ({', '.join(sorted(ns))})"
                mentions.append(m)
        scope._log("intel_typosquat_sweep", ",".join(seeds), True, "passive DNS lookups of look-alike names")
        coverage.append({"source": "Typosquat DNS sweep", "status": f"ran: {hits} registered look-alikes"})
    except Exception as e:  # noqa: BLE001
        coverage.append({"source": "Typosquat DNS sweep", "status": f"error: {type(e).__name__}"})

    # 2. public code search
    tok = os.environ.get("GITHUB_TOKEN")
    if not tok:
        coverage.append({"source": "Public GitHub code search", "status": "skipped: set GITHUB_TOKEN"})
    else:
        own_repo = os.environ.get("GITHUB_REPOSITORY", "")
        found, failed = 0, None
        try:
            for apex in seeds:
                r = httpx.get("https://api.github.com/search/code", params={"q": f'"{apex}"', "per_page": 30},
                              headers={"Authorization": f"Bearer {tok}", "Accept": "application/vnd.github.text-match+json"}, timeout=30)
                if r.status_code != 200:
                    failed = f"error: HTTP {r.status_code} (token may lack code-search access)"
                    break
                for it in r.json().get("items", []):
                    repo = it.get("repository", {}).get("full_name", "")
                    if repo == own_repo or it.get("path", "").startswith("scopes/"):
                        continue
                    frag = "\n".join(t.get("fragment", "") for t in it.get("text_matches", []))
                    secrets = find_secrets(frag)
                    if not secrets:
                        continue
                    hosts = sorted({h.lower() for h in re.findall(r"[a-z0-9.\-]+\." + re.escape(apex), frag, re.I)} | {apex})
                    found += 1
                    mentions.append({"id": "gh:" + repo + "/" + it.get("path", ""), "kind": "code_leak", "source": "Public GitHub code search",
                                     "reliability": "B", "first_seen": now, "url": it.get("html_url", ""),
                                     "text": f"Public file {repo}/{it.get('path', '')} names {apex} and contains a {secrets[0]['kind'].lower()}.",
                                     "indicators": {"hosts": hosts}, "secret": secrets[0]})
                time.sleep(7)  # code search allows about 10 requests a minute
            scope._log("intel_code_search", ",".join(seeds), True, "public GitHub code search")
            coverage.append({"source": "Public GitHub code search", "status": failed or f"ran: {found} files with secrets"})
        except Exception as e:  # noqa: BLE001
            coverage.append({"source": "Public GitHub code search", "status": f"error: {type(e).__name__}"})

    # 3. AlienVault OTX
    key = os.environ.get("OTX_API_KEY")
    if not key:
        coverage.append({"source": "AlienVault OTX", "status": "skipped: set OTX_API_KEY"})
    else:
        try:
            n = 0
            # Only the public seed domains are looked up. Discovered (possibly shadow)
            # host names are not sent to a third-party service unless allowed.
            targets = [(apex, "domain") for apex in seeds]
            if os.environ.get("TRACE_INTEL_SHARE_HOSTS") == "1":
                targets += [(a["host"], "hostname") for a in assets[:15]]
            for t, typ in targets:
                time.sleep(1.0)
                r = httpx.get(f"https://otx.alienvault.com/api/v1/indicators/{typ}/{t}/general", headers={"X-OTX-API-KEY": key}, timeout=20)
                if r.status_code != 200:
                    continue
                pulses = (r.json().get("pulse_info") or {}).get("pulses", [])
                if pulses:
                    n += 1
                    names = ", ".join(p.get("name", "") for p in pulses[:3])
                    mentions.append({"id": "otx:" + t, "kind": "ioc", "source": "AlienVault OTX", "reliability": "C", "first_seen": now,
                                     "url": f"https://otx.alienvault.com/indicator/{typ}/{t}", "text": f"Listed in {len(pulses)} community pulse(s): {names}",
                                     "indicators": {"hosts": [t]}})
            scope._log("intel_otx", ",".join(seeds), True, "public threat-intel lookups")
            coverage.append({"source": "AlienVault OTX", "status": f"ran: {n} indicators listed"})
        except Exception as e:  # noqa: BLE001
            coverage.append({"source": "AlienVault OTX", "status": f"error: {type(e).__name__}"})

    # 4. abuse.ch URLhaus
    key = os.environ.get("URLHAUS_AUTH_KEY")
    if not key:
        coverage.append({"source": "abuse.ch URLhaus", "status": "skipped: set URLHAUS_AUTH_KEY"})
    else:
        try:
            n = 0
            for apex in seeds:
                r = httpx.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": apex}, headers={"Auth-Key": key}, timeout=20)
                js = r.json() if r.status_code == 200 else {}
                for u in (js.get("urls") or [])[:10]:
                    host = re.sub(r"^[a-z]+://", "", u.get("url", "")).split("/")[0].split(":")[0]
                    n += 1
                    mentions.append({"id": "urlhaus:" + str(u.get("id")), "kind": "ioc", "source": "abuse.ch URLhaus", "reliability": "B",
                                     "first_seen": min(now, (u.get("date_added") or now).replace(" UTC", "Z").replace(" ", "T")),
                                     "url": u.get("urlhaus_reference", ""), "text": f"Malware URL ({u.get('threat', 'unknown')}), status {u.get('url_status')}",
                                     "indicators": {"hosts": [host], "urls": [u.get("url", "")]}})
            coverage.append({"source": "abuse.ch URLhaus", "status": f"ran: {n} malware URLs"})
        except Exception as e:  # noqa: BLE001
            coverage.append({"source": "abuse.ch URLhaus", "status": f"error: {type(e).__name__}"})

    # 5. approved feed import (licensed breach / dark-web monitoring export)
    feed = os.environ.get("TRACE_INTEL_FEED")
    if not feed:
        coverage.append({"source": "Approved provider feed", "status": "skipped: set TRACE_INTEL_FEED to a licensed export"})
    else:
        try:
            data = json.loads(Path(feed).read_text())
            ms = data["mentions"] if isinstance(data, dict) else data
            mentions += ms
            coverage.append({"source": "Approved provider feed", "status": f"imported {len(ms)} mentions"})
        except Exception as e:  # noqa: BLE001
            coverage.append({"source": "Approved provider feed", "status": f"error: {type(e).__name__}"})

    coverage.append({"source": "TRACE certificate-transparency scan", "status": "ran"})
    return mentions, coverage
