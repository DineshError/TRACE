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
import threading
import time
from urllib.parse import urljoin, urlparse

from ..scope import Scope

SAFE_PROBES = ["/openapi.json", "/swagger.json", "/v2/api-docs", "/graphql", "/actuator/health"]
UA = "TRACE-EASM/0.1 (authorised assessment)"


def _now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


class LiveSource:
    def __init__(self, timeout: float = 8.0, max_hosts: int = 150, pause: float | None = None, max_requests: int | None = None,
                 quick_from: dict | None = None, known_from: dict | None = None):
        # Quick re-check: only the previous scan's live assets are looked at again (no certificate
        # search, no look-alike sweep, threat intel carried over). Seconds instead of minutes.
        self.quick_from = quick_from
        self.known_from = known_from
        self.quick = quick_from is not None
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
        # Minimum gap between DNS lookups across ALL workers together (0.05 s = at most 20 per second).
        self.dns_pause = float(os.environ.get("TRACE_DNS_PAUSE", "0.05"))
        self.dns_workers = int(os.environ.get("TRACE_DNS_WORKERS", "8"))
        self._rl = threading.Lock()
        self._next_dns = 0.0
        self.ct_status: list[str] = []

    # ---------------------------------------------------------- passive
    def _certspotter_allowed(self) -> bool:
        """Cert Spotter's free tier allows 10 full-domain queries an hour. Every TRACE process
        (scan, monitor, dashboard) shares one budget kept next to the database, so a 30-minute
        full-scan schedule can never push us over their limit."""
        import json
        from .. import store
        from pathlib import Path
        f = Path(os.environ.get("TRACE_CERTSPOTTER_BUDGET") or store.DB.parent / "certspotter_budget.json")
        limit = int(os.environ.get("TRACE_CERTSPOTTER_PER_HOUR", "10"))
        with self._rl:
            try:
                used = [t for t in json.loads(f.read_text()) if t > time.time() - 3600]
            except Exception:  # noqa: BLE001  (no file yet, or unreadable: start a fresh budget)
                used = []
            if len(used) >= limit:
                return False
            used.append(time.time())
            try:
                f.parent.mkdir(parents=True, exist_ok=True)
                f.write_text(json.dumps(used))
            except OSError:
                pass
            return True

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
                         "wildcards": sorted({n.strip().lower() for n in row.get("name_value", "").split("\n") if n.strip().startswith("*.")}),
                         "issuer": row.get("issuer_name", ""), "not_before": row.get("not_before", ""),
                         "not_after": row.get("not_after", "")} for row in rows]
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
                if not self._certspotter_allowed():
                    err = "hourly free limit (10 queries) reached; it resets within the hour"
                    break
                params = {"domain": dom, "include_subdomains": "true", "expand": ["dns_names", "issuer"]}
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
                         "wildcards": sorted({n.lower() for n in row.get("dns_names", []) if n.startswith("*.")}),
                         "issuer": ((row.get("issuer") or {}).get("friendly_name") or (row.get("issuer") or {}).get("name") or "")
                         if isinstance(row.get("issuer"), dict) else "",
                         "not_before": row.get("not_before", ""), "not_after": row.get("not_after", "")} for row in rows]
            print(f"[trace] Cert Spotter also failed for {dom}: {err}")
        self.ct_status.append(f"certificate search failed for {query}")
        return []

    def intel(self, scope: Scope, assets: list[dict], lookalikes: list[dict]):
        """Phase 4 threat-intel mentions from lawful, passive sources."""
        from .intel_live import gather
        if self.quick:   # threat intel is carried over from the last full scan by the pipeline
            return [], [{"source": "Threat-intel sources", "status": "not queried: quick re-check"}]
        if all(d.endswith(Scope.RESERVED_TLDS) for d in scope.seed_domains):
            if scope.local_lab:   # the own lab's synthetic feed is a local file: nothing leaves this machine
                return gather(scope, assets, None, now=getattr(self, "observed_at", None))
            return [], [{"source": "Threat-intel sources", "status": "not queried: lab-only (reserved) domain never leaves this machine"}]
        fut = getattr(self, "_intel_future", None)
        if fut is not None:   # already running since the start of collection
            res = fut.result()
            self._intel_pool.shutdown(wait=False)
            return res
        # Stamp findings with this scan's observation time, so they are not
        # mistaken for items from after the scan and dropped.
        return gather(scope, assets, self.resolver(), now=getattr(self, "observed_at", None))

    lab_liveness = True

    def _throttle(self):
        """Global DNS speed limit shared by every worker thread."""
        if not self.dns_pause:
            return
        with self._rl:
            now = time.monotonic()
            slot = max(now, self._next_dns)
            self._next_dns = slot + self.dns_pause
        if slot > now:
            time.sleep(slot - now)

    def lab_running(self, target: str) -> bool:
        """Is the team's own lab container listening? (loopback/private address only)"""
        if not self.lab_liveness:
            return True
        import socket
        ip, _, port = target.rpartition(":")
        try:
            with socket.create_connection((ip, int(port)), timeout=0.5):
                return True
        except OSError:
            return False

    def resolver(self):
        import dns.resolver
        box = {}
        box_lock = threading.Lock()

        def res():   # created only when a real (non-lab) name is looked up
            with box_lock:
                if "r" not in box:
                    box["r"] = dns.resolver.Resolver()
                    box["r"].lifetime = self.timeout
            return box["r"]

        def q(host, rtype):
            if host.endswith(Scope.RESERVED_TLDS):
                lab = getattr(self, "local_map", {})
                return [lab[host].rsplit(":", 1)[0]] if rtype == "A" and host in lab else []
            self._throttle()
            try:
                return [r.to_text().strip('"').rstrip(".") for r in res().resolve(host, rtype)]
            except Exception:
                return []

        def resolve(host: str):
            lab = getattr(self, "local_map", {})
            if host.endswith(Scope.RESERVED_TLDS):   # reserved names never go to public DNS
                if host not in lab or not self.lab_running(lab[host]):
                    return None   # a lab container that is not running does not exist, like a name not in DNS
                return {"A": [lab[host].rsplit(":", 1)[0]], "status": "NOERROR"}
            self._throttle()
            try:
                ans = res().resolve(host, "A")
                rec = {"A": [r.to_text() for r in ans], "status": "NOERROR"}
                try:
                    chain = ans.chaining_result.cnames
                    if chain:
                        rec["CNAME"] = chain[0][0].target.to_text().rstrip(".")
                except Exception:  # noqa: BLE001
                    pass
                return rec
            except dns.resolver.NXDOMAIN as e:
                try:
                    final = str(e.canonical_name).rstrip(".")
                except Exception:  # noqa: BLE001
                    final = host
                if final and final.lower() != host.lower():
                    # The name is a CNAME whose target does not exist: a dangling record (one lookup told us).
                    return {"A": [], "status": "NOERROR", "CNAME": final, "CNAME_target_status": "NXDOMAIN",
                            "CNAME_target_domain_registered": domain_registered(final)}
                return None
            except dns.resolver.NoAnswer:
                pass   # exists without an A record: check for a CNAME below
            except Exception:  # noqa: BLE001  (timeout, server error)
                pass
            a = []
            cname = q(host, "CNAME")
            if not cname:
                return None
            rec = {"A": a, "status": "NOERROR"}
            if cname:
                rec["CNAME"] = cname[0]
                if not a:
                    # Only a real NXDOMAIN answer counts: a timeout or server error proves nothing.
                    st = status_of(cname[0])
                    if st == "NXDOMAIN":
                        rec["CNAME_target_status"] = "NXDOMAIN"
                        rec["CNAME_target_domain_registered"] = domain_registered(cname[0])
                    elif st != "NOERROR":
                        rec["CNAME_target_check"] = st
            return rec

        def status_of(name):
            n = str(name).lower().rstrip(".")
            if n.endswith(Scope.RESERVED_TLDS):   # lab names are answered locally, never by public DNS
                lab = getattr(self, "local_map", {})
                return "NOERROR" if n in lab and self.lab_running(lab[n]) else "NXDOMAIN"
            self._throttle()
            try:
                res().resolve(name, "A")
                return "NOERROR"
            except dns.resolver.NXDOMAIN:
                return "NXDOMAIN"
            except dns.resolver.NoAnswer:
                return "NOERROR"
            except Exception as e:  # noqa: BLE001  (timeout, SERVFAIL, no nameservers)
                return "UNKNOWN (" + type(e).__name__ + ")"
        def domain_registered(name):
            """Is the registrable domain of a name registered at all? (NS lookup; None if unsure)"""
            from ..util import apex_of
            if str(name).lower().rstrip(".").endswith(Scope.RESERVED_TLDS):
                return True   # reserved lab domain: never looked up in public DNS
            self._throttle()
            try:
                res().resolve(apex_of(name), "NS")
                return True
            except dns.resolver.NXDOMAIN:
                return False
            except dns.resolver.NoAnswer:
                return True
            except Exception:  # noqa: BLE001
                return None

        def q_strict(host, rtype):
            """Like q, but tells "no such record" ([]) apart from a failed lookup (None),
            so a DNS timeout is never reported as a missing SPF, DMARC or CAA record."""
            if host.endswith(Scope.RESERVED_TLDS):
                return None
            self._throttle()
            try:
                return [r.to_text().strip('"').rstrip(".") for r in res().resolve(host, rtype)]
            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                return []
            except Exception:  # noqa: BLE001
                return None

        resolve.q = q
        resolve.q_strict = q_strict
        resolve.status_of = status_of
        resolve.domain_registered = domain_registered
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
        # Email security and certificate-authority records: ordinary public DNS lookups, full scans only.
        # Lab (reserved) names are never sent to public DNS.
        if not self.quick:
            from ..engines.hygiene import DKIM_SELECTORS
            obs["mail"] = {}
            for apex in scope.seed_domains:
                if apex.endswith(Scope.RESERVED_TLDS):
                    continue
                qs = getattr(resolve, "q_strict", resolve.q)
                obs["mail"][apex] = {"txt": qs(apex, "TXT"), "dmarc": qs("_dmarc." + apex, "TXT"), "caa": qs(apex, "CAA"),
                                     "dkim": {sel: qs(f"{sel}._domainkey.{apex}", "TXT") or [] for sel in DKIM_SELECTORS}}
        # Wildcard DNS check: if random names resolve, DNS no longer proves a host exists.
        import secrets
        obs["wildcard"] = dict((self.quick_from or {}).get("collection", {}).get("wildcard_dns") or {}) if self.quick else {}
        for apex in ([] if self.quick else scope.seed_domains):
            hits = [resolve(f"trace-wc-{secrets.token_hex(5)}.{apex}") for _ in range(2)]
            if all(hits):
                obs["wildcard"][apex] = sorted({ip for h in hits for ip in h.get("A", [])} | {h.get("CNAME") for h in hits if h.get("CNAME")})
                print(f"[trace] {apex} has wildcard DNS: names answered only by it are not counted as assets")
        # Threat-intel lookups only need the seed domains: start them now, in the background,
        # so they run during the DNS phase instead of after it.
        self._intel_future = None
        # Lab-only (reserved) names never leave our machine: no threat-intel or certificate lookups.
        lab_only = all(d.endswith(Scope.RESERVED_TLDS) for d in scope.seed_domains)
        if not scope.local_lab and not lab_only and not self.quick and os.environ.get("TRACE_INTEL_SHARE_HOSTS") != "1":
            from concurrent.futures import ThreadPoolExecutor
            from .intel_live import gather
            self._intel_pool = ThreadPoolExecutor(max_workers=1)
            self._intel_future = self._intel_pool.submit(gather, scope, [], self.resolver(), None, self.observed_at)
        txt = [t for a in scope.seed_domains for t in obs["dns"][a]["TXT"]]
        scope.verify_ownership(txt)

        seen = set()
        queries = [] if self.quick else [(f"%.{q}", None) for q in scope.seed_domains] + \
            ([] if lab_only or scope.local_lab else [(f"%{kw}%", 300) for kw in scope.keywords])
        if not self.quick and self.known_from:
            # Names already known from the last scan go into the parallel DNS check with everything
            # else (the pipeline re-checks them too, so a failed certificate search never hides one).
            seen.update(a["host"] for a in self.known_from.get("assets", []))
        if self.quick:
            seen.update(a["host"] for a in self.quick_from.get("assets", []))
            self.ct_status.append(f"quick re-check of {len(seen)} known assets from scan {self.quick_from.get('scan_id')} (no certificate search)")
        from concurrent.futures import ThreadPoolExecutor

        def one(qc):
            try:
                rows = self.ct_search(qc[0])
                return rows[: qc[1]] if qc[1] else rows
            except Exception:  # noqa: BLE001
                return []
        with ThreadPoolExecutor(max_workers=max(1, len(queries) or 1)) as pool:   # the certificate services answer slowly: ask in parallel
            for rows in pool.map(one, queries):
                for c in rows:
                    obs["ct"].append(c)
                    seen.update(c["sans"])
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
        contact_hosts, dns_only = [], []
        for host in hosts:
            # A quick re-check never visits web pages (DNS only); page results are carried over by the pipeline.
            if not self.quick and scope.ownership_verified and (scope.in_scope(host) or scope.public_fetch_outside_scope) and http_budget > 0:
                contact_hosts.append(host)
                http_budget -= 1
            else:
                dns_only.append(host)
        # DNS-only names: looked up in parallel, under the shared DNS speed limit.
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(max_workers=max(1, self.dns_workers)) as pool:
            for i, (host, rec) in enumerate(zip(dns_only, pool.map(resolve, dns_only)), 1):
                if rec:
                    obs["dns"][host] = rec
                if i % 250 == 0:
                    print(f"[trace] {i}/{len(dns_only)} names checked")
        # Hosts that get page requests: one at a time, with the gentle per-host pause.
        for host in contact_hosts:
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
