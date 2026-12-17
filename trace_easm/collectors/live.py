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
    def __init__(self, timeout: float = 8.0, max_hosts: int = 150, pause: float | None = None, max_requests: int | None = None):
        self.timeout = timeout
        self.max_hosts = max_hosts
        # Seconds between hosts. Production banking sites sit behind WAFs and rate
        # rules, so the default is slow (about 3 s, with random jitter so the
        # requests do not arrive in a fixed rhythm). TRACE_PAUSE overrides it.
        self.pause = pause if pause is not None else float(os.environ.get("TRACE_PAUSE", "3"))
        # Pause between individual requests to the same host, and a hard cap on
        # HTTP requests per scan, so one scan can never become a flood.
        self.req_pause = float(os.environ.get("TRACE_REQUEST_PAUSE", "1"))
        self.max_requests = max_requests or int(os.environ.get("TRACE_MAX_REQUESTS", "1000"))
        self.requests_made = 0
        self.ct_backoff = float(os.environ.get("TRACE_CT_BACKOFF", "10"))
        self.max_dns = int(os.environ.get("TRACE_MAX_DNS", "3000"))
        self.certspotter_pages = int(os.environ.get("TRACE_CERTSPOTTER_PAGES", "30"))
        self.dns_pause = float(os.environ.get("TRACE_DNS_PAUSE", "0.1"))
        self.ct_status: list[str] = []

    # ---------------------------------------------------------- passive
    def ct_search(self, query: str) -> list[dict]:
        """Certificate transparency via crt.sh, retried (it is often overloaded),
        with Cert Spotter as a fallback for exact-domain searches."""
        import httpx
        if query.strip("%").lstrip(".").endswith(Scope.RESERVED_TLDS) or getattr(self, "local_map", None):
            self.ct_status.append(f"certificate search skipped for {query}: local lab (reserved domain)")
            return []
        last = None
        for attempt in range(3):
            try:
                r = httpx.get("https://crt.sh/", params={"q": query, "output": "json"}, timeout=60, headers={"User-Agent": UA})
                r.raise_for_status()
                rows = r.json()
                self.ct_status.append(f"crt.sh {query}: {len(rows)} certificates")
                return [{"id": f"crt-{row.get('id')}",
                         "sans": sorted({n.strip().lower().lstrip("*.") for n in row.get("name_value", "").split("\n") if n.strip()}),
                         "issuer": row.get("issuer_name", ""), "not_before": row.get("not_before", "")} for row in rows]
            except Exception as e:  # noqa: BLE001
                last = e
                if attempt < 2:
                    time.sleep(self.ct_backoff * (attempt + 1))
        print(f"[trace] crt.sh failed for {query!r} after 3 tries: {last}")
        if query.startswith("%."):
            dom = query[2:]
            # Cert Spotter returns 100 certificates per page; follow the pages (politely, capped).
            rows, after, pages, err = [], None, 0, None
            while pages < self.certspotter_pages:
                params = {"domain": dom, "include_subdomains": "true", "expand": "dns_names"}
                if after:
                    params["after"] = after
                try:
                    r = httpx.get("https://api.certspotter.com/v1/issuances", params=params, timeout=60, headers={"User-Agent": UA})
                    r.raise_for_status()
                    page = r.json()
                except Exception as e:  # noqa: BLE001
                    err = e
                    break
                pages += 1
                rows += page
                if len(page) < 100:
                    break
                after = page[-1].get("id")
                time.sleep(self.ct_backoff / 5)
            if rows:
                more = " (page limit reached)" if pages >= self.certspotter_pages else ""
                self.ct_status.append(f"crt.sh failed; Cert Spotter {dom}: {len(rows)} certificates from {pages} pages{more}")
                print(f"[trace] used Cert Spotter for {dom}: {len(rows)} certificates")
                return [{"id": f"cs-{row.get('id')}", "sans": sorted({n.lower().lstrip("*.") for n in row.get("dns_names", [])}),
                         "issuer": "", "not_before": row.get("not_before", "")} for row in rows]
            print(f"[trace] Cert Spotter also failed for {dom}: {err}")
        self.ct_status.append(f"certificate search failed for {query}")
        return []

    def intel(self, scope: Scope, assets: list[dict], lookalikes: list[dict]):
        """Phase 4 threat-intel mentions from lawful, passive sources."""
        from .intel_live import gather
        # Stamp findings with this scan's observation time, so they are not
        # mistaken for items from after the scan and dropped.
        return gather(scope, assets, self.resolver(), now=getattr(self, "observed_at", None))

    def resolver(self):
        import dns.resolver
        box = {}

        def res():   # created only when a real (non-lab) name is looked up
            if "r" not in box:
                box["r"] = dns.resolver.Resolver()
                box["r"].lifetime = self.timeout
            return box["r"]

        def q(host, rtype):
            if host.endswith(Scope.RESERVED_TLDS):
                lab = getattr(self, "local_map", {})
                return [lab[host].rsplit(":", 1)[0]] if rtype == "A" and host in lab else []
            if self.dns_pause:
                time.sleep(self.dns_pause)
            try:
                return [r.to_text().strip('"').rstrip(".") for r in res().resolve(host, rtype)]
            except Exception:
                return []

        def resolve(host: str):
            lab = getattr(self, "local_map", {})
            if host.endswith(Scope.RESERVED_TLDS):   # reserved names never go to public DNS
                return {"A": [lab[host].rsplit(":", 1)[0]], "status": "NOERROR"} if host in lab else None
            a = q(host, "A")
            cname = q(host, "CNAME")
            if not a and not cname:
                return None
            rec = {"A": a, "status": "NOERROR"}
            if cname:
                rec["CNAME"] = cname[0]
                if not a:
                    # Only a real NXDOMAIN answer counts: a timeout or server error proves nothing.
                    st = status_of(cname[0])
                    if st == "NXDOMAIN":
                        rec["CNAME_target_status"] = "NXDOMAIN"
                    elif st != "NOERROR":
                        rec["CNAME_target_check"] = st
            return rec

        def status_of(name):
            if self.dns_pause:
                time.sleep(self.dns_pause)
            try:
                res().resolve(name, "A")
                return "NOERROR"
            except dns.resolver.NXDOMAIN:
                return "NXDOMAIN"
            except dns.resolver.NoAnswer:
                return "NOERROR"
            except Exception as e:  # noqa: BLE001  (timeout, SERVFAIL, no nameservers)
                return "UNKNOWN (" + type(e).__name__ + ")"
        resolve.q = q
        resolve.status_of = status_of
        return resolve

    # ---------------------------------------------------------- collect
    def collect(self, scope: Scope) -> dict:
        import httpx
        import mmh3

        self.observed_at = _now()
        self.local_map = dict(scope.local_lab)
        obs = {"org": scope.organisation, "observed_at": self.observed_at, "ct": [], "dns": {}, "rdap": {}, "asn": {},
               "http": {}, "js": {}, "banners": {}, "ports": {}, "archive": [], "probes": {}}
        resolve = self.resolver()
        for apex in scope.seed_domains:
            obs["dns"][apex] = {"A": resolve.q(apex, "A"), "MX": resolve.q(apex, "MX"), "NS": resolve.q(apex, "NS"),
                                "TXT": resolve.q(apex, "TXT"), "status": "NOERROR"}
        # Wildcard DNS check: if random names resolve, DNS no longer proves a host exists.
        import secrets
        obs["wildcard"] = {}
        for apex in scope.seed_domains:
            hits = [resolve(f"trace-wc-{secrets.token_hex(5)}.{apex}") for _ in range(2)]
            if all(hits):
                obs["wildcard"][apex] = sorted({ip for h in hits for ip in h.get("A", [])} | {h.get("CNAME") for h in hits if h.get("CNAME")})
                print(f"[trace] {apex} has wildcard DNS: names answered only by it are not counted as assets")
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
        ordered = sorted(seen, key=lambda h: (h not in scope.inventory, not scope.in_apex(h), h))
        # Every name under the organisation's own domains gets a DNS lookup (passive), so assets
        # are only names that exist today. Other companies' names are only looked up for
        # attribution, capped. Page requests stay capped at max_hosts and need authorisation.
        own = [h for h in ordered if scope.in_scope(h)][: self.max_dns]
        other = [h for h in ordered if not scope.in_scope(h)][: self.max_hosts]
        hosts = own + other
        print(f"[trace] {len(hosts)} candidate hosts ({len(own)} under the authorised domains); checking DNS")
        self._client = httpx.Client(timeout=self.timeout, follow_redirects=False, headers={"User-Agent": UA}, verify=True)
        self._resolve = resolve
        http_budget = self.max_hosts
        for i, host in enumerate(hosts, 1):
            if i % 200 == 0:
                print(f"[trace] {i}/{len(hosts)} names checked")
            contact = scope.ownership_verified and (scope.in_scope(host) or scope.public_fetch_outside_scope) and http_budget > 0
            if not contact:
                rec = resolve(host)
                if rec:
                    obs["dns"][host] = rec
                continue
            http_budget -= 1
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
            if got.get("unreachable"):
                obs.setdefault("unreachable", {})[host] = got["unreachable"]
        obs["ct_status"] = self.ct_status
        return obs

    def _get(self, url: str, scope: Scope, hops: int = 3):
        """GET with a pause, a per-scan request cap, and redirects followed only
        while they stay inside the authorised domains (a redirect to a payment
        gateway or other third party is recorded, never requested)."""
        for _ in range(hops + 1):
            if self.requests_made >= self.max_requests:
                scope._log("http_get", url, False, f"request cap of {self.max_requests} reached")
                raise RuntimeError("request cap reached")
            time.sleep(self.req_pause * random.uniform(0.6, 1.6))
            self.requests_made += 1
            host = urlparse(url).hostname or ""
            lab = getattr(self, "local_map", {})
            if host in lab:   # own container: connect to its local address, keep the lab name as Host
                u = urlparse(url)
                r = self._client.get(u._replace(scheme="http", netloc=lab[host]).geturl(), headers={"Host": host})
            else:
                r = self._client.get(url)
            if r.is_redirect and r.headers.get("location"):
                nxt = urljoin(url, r.headers["location"])
                h = urlparse(nxt).hostname or ""
                if not scope.in_scope(h):
                    scope._log("redirect", nxt, False, "redirect leaves the authorised domains: not followed")
                    return r
                url = nxt
                continue
            return r
        return r

    def fetch(self, host: str, scope: Scope) -> dict:
        """DNS, home page, same-origin scripts and (in scope only) safe probes for one host."""
        import httpx
        import mmh3

        if not hasattr(self, "_client"):
            self._client = httpx.Client(timeout=self.timeout, follow_redirects=False, headers={"User-Agent": UA}, verify=True)
            self._resolve = self.resolver()
        client = self._client
        out: dict = {"dns": self._resolve(host)}
        if not out["dns"]:
            return out
        if not scope.allow_http("home_page", host):
            return out  # passive only: DNS and certificate data, no request to the host
        r, base, errs = None, None, []
        for scheme in (("http",) if host in getattr(self, "local_map", {}) else ("https", "http")):
            try:
                r = self._get(f"{scheme}://{host}/", scope)
                base = f"{scheme}://{host}"
                break
            except Exception as e:  # noqa: BLE001
                errs.append(f"{scheme}: {type(e).__name__}")
        if r is None:
            # Never hide a failure: "nothing found" and "could not look" are different results.
            out["unreachable"] = "; ".join(errs)
            scope._log("home_page_result", host, False, "unreachable (" + out["unreachable"] + ")")
            print(f"[trace] {host} unreachable: {out['unreachable']}")
            return out
        html = r.text[:200_000]
        m = re.search(r"<title[^>]*>(.*?)</title>", html, re.S | re.I)
        title = m.group(1).strip() if m else ""
        scripts = re.findall(r'<script[^>]+src="([^"]+)"', html, re.I)
        fav = None
        try:
            fr = self._get(f"{base}/favicon.ico", scope)
            if fr.status_code == 200 and fr.content:
                fav = mmh3.hash(base64.encodebytes(fr.content))
        except Exception:
            pass
        robots = ""
        try:
            rr = self._get(f"{base}/robots.txt", scope)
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
                        out["js"][url] = self._get(url, scope).text[:500_000]
                    except Exception:
                        pass
        if scope.allow_active("safe_probes", host):
            out["probes"] = {}
            for p in SAFE_PROBES:
                try:
                    pr = self._get(f"{base}{p}", scope)
                    if pr.status_code < 400:
                        out["probes"][p] = {"status": pr.status_code, "body": pr.text[:20_000]}
                except Exception:
                    pass
        return out