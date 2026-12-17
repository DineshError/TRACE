"""Live collectors for a real, authorised scan.

Passive: certificate transparency (crt.sh) and public DNS.
Public fetch: one GET of each candidate's home page, as a browser would, to
read its title, headers, analytics IDs and favicon for attribution.
Active (only on hosts the scope guard allows): safe probes for API specs.

ASN and RDAP lookups are not included in the live build yet; the engines
treat missing features as unknown.
"""
from __future__ import annotations

import base64
import re
import os
import random
import time
from urllib.parse import urljoin, urlparse

from ..scope import Scope

SAFE_PROBES = ["/openapi.json", "/swagger.json", "/v2/api-docs", "/graphql", "/actuator/health"]
UA = "TRACE-EASM/0.1 (authorised assessment)"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class LiveSource:
    def __init__(self, timeout: float = 8.0, max_hosts: int = 150, pause: float | None = None):
        self.timeout = timeout
        self.max_hosts = max_hosts
        # Seconds between hosts. Production banking sites sit behind WAFs and rate
        # rules, so the default is slow (about 3 s, with random jitter so the
        # requests do not arrive in a fixed rhythm). TRACE_PAUSE overrides it.
        self.pause = pause if pause is not None else float(os.environ.get("TRACE_PAUSE", "3"))

    # ---------------------------------------------------------- passive
    def ct_search(self, query: str) -> list[dict]:
        import httpx
        try:
            r = httpx.get("https://crt.sh/", params={"q": query, "output": "json"}, timeout=60, headers={"User-Agent": UA})
            r.raise_for_status()
            rows = r.json()
        except Exception as e:  # crt.sh is often slow; carry on with the other sources
            print(f"[trace] certificate transparency lookup for {query!r} failed: {e}")
            return []
        r_json = rows
        out = []
        for row in r_json:
            sans = sorted({n.strip().lower().lstrip("*.") for n in row.get("name_value", "").split("\n") if n.strip()})
            out.append({"id": f"crt-{row.get('id')}", "sans": sans, "issuer": row.get("issuer_name", ""),
                        "not_before": row.get("not_before", "")})
        return out

    def intel(self, scope: Scope, assets: list[dict], lookalikes: list[dict]):
        """Phase 4 threat-intel mentions from lawful, passive sources."""
        from .intel_live import gather
        return gather(scope, assets, self.resolver())

    def resolver(self):
        import dns.resolver
        res = dns.resolver.Resolver()
        res.lifetime = self.timeout

        def q(host, rtype):
            try:
                return [r.to_text().strip('"').rstrip(".") for r in res.resolve(host, rtype)]
            except Exception:
                return []

        def resolve(host: str):
            a = q(host, "A")
            cname = q(host, "CNAME")
            if not a and not cname:
                return None
            rec = {"A": a, "status": "NOERROR"}
            if cname:
                rec["CNAME"] = cname[0]
                if not q(cname[0], "A") and not q(cname[0], "CNAME"):
                    rec["CNAME_target_status"] = "NXDOMAIN"
            return rec
        resolve.q = q
        return resolve

    # ---------------------------------------------------------- collect
    def collect(self, scope: Scope) -> dict:
        import httpx
        import mmh3

        obs = {"org": scope.organisation, "observed_at": _now(), "ct": [], "dns": {}, "rdap": {}, "asn": {},
               "http": {}, "js": {}, "banners": {}, "ports": {}, "archive": [], "probes": {}}
        resolve = self.resolver()
        for apex in scope.seed_domains:
            obs["dns"][apex] = {"A": resolve.q(apex, "A"), "MX": resolve.q(apex, "MX"), "NS": resolve.q(apex, "NS"),
                                "TXT": resolve.q(apex, "TXT"), "status": "NOERROR"}
        txt = [t for a in scope.seed_domains for t in obs["dns"][a]["TXT"]]
        scope.verify_ownership(txt)

        seen = set()
        for q in scope.seed_domains:
            for c in self.ct_search(f"%.{q}"):
                obs["ct"].append(c)
                seen.update(c["sans"])
        for kw in scope.keywords:
            try:
                for c in self.ct_search(f"%{kw}%")[:300]:
                    obs["ct"].append(c)
                    seen.update(c["sans"])
            except Exception:
                pass
        seen.update(h for h in scope.inventory)
        hosts = sorted(seen, key=lambda h: (h not in scope.inventory, not scope.in_apex(h), h))[: self.max_hosts]
        print(f"[trace] {len(hosts)} candidate hosts")
        self._client = httpx.Client(timeout=self.timeout, follow_redirects=True, headers={"User-Agent": UA}, verify=True)
        self._resolve = resolve
        for host in hosts:
            time.sleep(self.pause * random.uniform(0.6, 1.6))
            got = self.fetch(host, scope)
            if not got.get("dns"):
                continue
            obs["dns"][host] = got["dns"]
            if got.get("http"):
                obs["http"][host] = got["http"]
            obs["js"].update(got.get("js", {}))
            if got.get("probes") is not None:
                obs["probes"][host] = got["probes"]
        return obs

    def fetch(self, host: str, scope: Scope) -> dict:
        """DNS, home page, same-origin scripts and (in scope only) safe probes for one host."""
        import httpx
        import mmh3

        if not hasattr(self, "_client"):
            self._client = httpx.Client(timeout=self.timeout, follow_redirects=True, headers={"User-Agent": UA}, verify=True)
            self._resolve = self.resolver()
        client = self._client
        out: dict = {"dns": self._resolve(host)}
        if not out["dns"]:
            return out
        r, base = None, None
        for scheme in ("https", "http"):
            try:
                r = client.get(f"{scheme}://{host}/")
                base = f"{scheme}://{host}"
                break
            except Exception:
                continue
        if r is None:
            return out
        scope._log("public_fetch", host, True, "single home-page request")
        html = r.text[:200_000]
        m = re.search(r"<title[^>]*>(.*?)</title>", html, re.S | re.I)
        title = m.group(1).strip() if m else ""
        scripts = re.findall(r'<script[^>]+src="([^"]+)"', html, re.I)
        fav = None
        try:
            fr = client.get(f"{base}/favicon.ico")
            if fr.status_code == 200 and fr.content:
                fav = mmh3.hash(base64.encodebytes(fr.content))
        except Exception:
            pass
        robots = ""
        try:
            rr = client.get(f"{base}/robots.txt")
            robots = rr.text[:2000] if rr.status_code == 200 else ""
        except Exception:
            pass
        out["http"] = {"status": r.status_code, "headers": dict(r.headers), "title": title, "html": html,
                       "favicon_mmh3": fav, "robots": robots, "scripts": scripts}
        out["js"] = {}
        if scope.allow_active("fetch_js", host):
            for s in scripts[:10]:
                url = urljoin(f"{base}/", s)
                if urlparse(url).hostname == host:
                    try:
                        out["js"][url] = client.get(url).text[:500_000]
                    except Exception:
                        pass
        if scope.allow_active("safe_probes", host):
            out["probes"] = {}
            for p in SAFE_PROBES:
                try:
                    pr = client.get(f"{base}{p}")
                    if pr.status_code < 400:
                        out["probes"][p] = {"status": pr.status_code, "body": pr.text[:20_000]}
                except Exception:
                    pass
        return out