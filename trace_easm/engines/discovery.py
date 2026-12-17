"""Candidate discovery and AI subdomain prediction."""
from __future__ import annotations

from collections import Counter

from ..util import ENV_TOKENS, first_label, label_tokens


def candidate_hosts(obs: dict, scope) -> dict[str, list[str]]:
    """Every hostname seen, with where it was seen."""
    seen: dict[str, list[str]] = {}
    for cert in obs["ct"]:
        for name in cert["sans"]:
            seen.setdefault(name, []).append(f"certificate {cert['id']}")
    for name in obs["dns"]:
        seen.setdefault(name, []).append("dns")
    # A bare registrable domain is a domain, not a host, when it has a www twin or is a seed.
    hosts = {}
    for name, src in seen.items():
        if name.count(".") == 1 and f"www.{name}" in seen:
            continue
        hosts[name] = sorted(set(src))
    return hosts


def predict_subdomains(owned: list[str], apex: str, resolve, top_n: int = 20) -> dict:
    """Learn the organisation's naming grammar (environment x function) from
    attributed hosts and propose likely unseen names, then check each by DNS.

    Score = P(env) * P(func) * (1 + affinity), where affinity rewards functions
    that already appear in several environments (an api that has a uat and a
    test copy probably has a dev and a staging copy too)."""
    in_apex = [h for h in owned if h.endswith("." + apex)]
    envs, funcs, pairs = Counter(), Counter(), Counter()
    for h in in_apex:
        toks = label_tokens(h)
        env = [t for t in toks if t in ENV_TOKENS]
        fn = [t for t in toks if t not in ENV_TOKENS]
        for f in fn:
            funcs[f] += 1
        for e in env:
            envs[e] += 1
            for f in fn:
                pairs[f] += 1
    existing = {first_label(h) for h in in_apex}
    total_e, total_f = sum(envs.values()) or 1, sum(funcs.values()) or 1
    scored = []
    for e in envs:
        for f in funcs:
            if f in ENV_TOKENS:
                continue
            name = f"{e}-{f}"
            if name in existing:
                continue
            s = (envs[e] / total_e) * (funcs[f] / total_f) * (1 + pairs[f])
            scored.append((s, name))
    scored.sort(key=lambda x: (-x[0], x[1]))
    queried, hits = [], []
    for s, name in scored[:top_n]:
        host = f"{name}.{apex}"
        rec = resolve(host)
        queried.append({"host": host, "score": round(s, 4), "resolved": bool(rec)})
        if rec:
            hits.append(host)
    return {"grammar": {"environments": dict(envs), "functions": dict(funcs)},
            "queried": queried, "hits": hits,
            "hit_rate": round(len(hits) / len(queried), 3) if queried else 0.0}


# Common names under an organisation's own domain. Used only when certificate
# logs give little (crt.sh down, or HTTP-only sites that never had a certificate).
# Plain DNS lookups of the organisation's own names: passive, nothing is sent to
# the hosts themselves.
COMMON_NAMES = ["www", "mail", "api", "portal", "login", "netbanking", "ib", "m", "mobile", "app", "secure", "online",
                "vpn", "remote", "sso", "auth", "id", "dev", "uat", "test", "staging", "sandbox", "careers", "blog",
                "docs", "support", "help", "status", "cdn", "static", "partner", "payments", "pay", "cards", "loans",
                "investor", "corporate", "rest", "testphp", "testasp", "testaspnet", "testhtml5"]


def wordlist_sweep(seeds: list[str], known: set, resolve, min_known: int = 10) -> dict:
    """Fallback discovery: when fewer than min_known hosts are known for a seed,
    look up common names under it by DNS."""
    queried, hits = [], []
    for apex in seeds:
        have = [h for h in known if h == apex or h.endswith("." + apex)]
        if len(have) >= min_known:
            continue
        for n in COMMON_NAMES:
            host = f"{n}.{apex}"
            if host in known:
                continue
            ok = bool(resolve(host))
            queried.append(host)
            if ok:
                hits.append(host)
    return {"queried": len(queried), "hits": hits}