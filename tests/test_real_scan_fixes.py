"""Regression tests for problems seen in the first real scans (vulnweb.com and
au.bank.in, 17 Dec 2026). Everything runs against a simulated internet."""
import httpx
import pytest

from trace_easm.collectors import live as L
from trace_easm.pipeline import run
from trace_easm.scope import Scope

SEED = "demo-bank.example"


class Net:
    """A tiny fake internet: DNS records, NS records, and which sites answer."""
    def __init__(self, a=None, ns=None, cname=None, down=()):
        self.a, self.ns, self.cname, self.down = a or {}, ns or {}, cname or {}, set(down)


def make_source(net, monkeypatch, crt=None, certspotter=None):
    calls = {"crt": 0, "certspotter": 0, "http": []}

    def fake_get(url, params=None, **k):
        req = httpx.Request("GET", url)
        if "crt.sh" in url:
            calls["crt"] += 1
            return crt(params) if crt else httpx.Response(200, json=[], request=req)
        if "certspotter" in url:
            calls["certspotter"] += 1
            return certspotter(params) if certspotter else httpx.Response(200, json=[], request=req)
        return httpx.Response(404, request=req)

    def site(req):
        calls["http"].append(req.url.host)
        if req.url.host in net.down:
            raise httpx.ConnectTimeout("timed out", request=req)
        return httpx.Response(200, headers={"server": "nginx/1.18.0"}, text="<title>Demo Bank</title>")

    real_client = httpx.Client
    monkeypatch.setattr(httpx, "get", fake_get)
    monkeypatch.setattr(httpx, "post", lambda *a, **k: httpx.Response(404, request=httpx.Request("POST", a[0])))
    monkeypatch.setattr(httpx, "Client", lambda *a, **k: real_client(transport=httpx.MockTransport(site)))
    for k in ("GITHUB_TOKEN", "OTX_API_KEY", "URLHAUS_AUTH_KEY", "TRACE_INTEL_FEED"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("TRACE_DNS_PAUSE", "0")
    monkeypatch.setenv("TRACE_CT_BACKOFF", "0")

    class Src(L.LiveSource):
        def resolver(self):
            def q(host, rtype):
                if rtype == "A" and host in net.a:
                    return [net.a[host]]
                if rtype == "NS":
                    return net.ns.get(host, [])
                if rtype == "CNAME" and host in net.cname:
                    return [net.cname[host]]
                return []

            def resolve(host):
                if host in net.a or host in net.cname:
                    rec = {"A": [net.a[host]] if host in net.a else [], "status": "NOERROR"}
                    if host in net.cname:
                        rec["CNAME"] = net.cname[host]
                    return rec
                return None
            resolve.q = q
            return resolve
    src = Src(pause=0)
    src.req_pause = 0
    return src, calls


def test_crtsh_failure_is_retried_then_cert_spotter_is_used(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "10.0.0.1", "netbanking." + SEED: "10.0.0.2"})
    src, calls = make_source(net, monkeypatch,
                             crt=lambda p: httpx.Response(502, request=httpx.Request("GET", "https://crt.sh/")),
                             certspotter=lambda p: httpx.Response(200, request=httpx.Request("GET", "https://api.certspotter.com/"),
                                                                  json=[{"id": 1, "dns_names": ["netbanking." + SEED]}]))
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    assert calls["crt"] >= 3 and calls["certspotter"] >= 1                    # retried, then fell back
    assert "netbanking." + SEED in {a["host"] for a in r["assets"]}
    assert any("Cert Spotter" in s for s in r["collection"]["certificate_search"])


def test_common_names_found_when_certificates_give_nothing(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "netbanking." + SEED: "10.0.0.2", "uat." + SEED: "10.0.0.3"})
    src, calls = make_source(net, monkeypatch)
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    hosts = {a["host"]: a for a in r["assets"]}
    assert {"netbanking." + SEED, "uat." + SEED} <= set(hosts)
    assert "common name (DNS)" in hosts["uat." + SEED]["sources"]
    assert hosts["uat." + SEED]["environment"] != "Production"
    assert calls["http"] == []                                                  # still fully passive


def test_unreachable_sites_are_reported_not_hidden(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "10.0.0.1", "app." + SEED: "10.0.0.5"}, down={"app." + SEED})
    src, calls = make_source(net, monkeypatch)
    r = run(src, Scope.quick(SEED, authorised_by="test"), scan_id="t", mode="live")
    app = [a for a in r["assets"] if a["host"] == "app." + SEED][0]
    assert app["unreachable"] and "ConnectTimeout" in app["unreachable"] and not app["page_fetched"]
    assert r["summary"]["unreachable_hosts"] >= 1
    assert any(a["action"] == "home_page_result" and a["target"] == "app." + SEED for a in r["audit"])


def test_assets_not_rediscovered_are_rechecked_not_reported_removed(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "10.0.0.1", "legacy." + SEED: "10.0.0.9", "old." + SEED: "10.0.0.8"})
    src, _ = make_source(net, monkeypatch)
    first = Scope.quick(SEED)
    first.inventory += ["legacy." + SEED, "old." + SEED]                       # known at the first scan
    prev = run(src, first, scan_id="t1", mode="live")
    assert {"legacy." + SEED, "old." + SEED} <= {a["host"] for a in prev["assets"]}
    del net.a["old." + SEED]                                                    # old really disappeared
    src, _ = make_source(net, monkeypatch)
    r = run(src, Scope.quick(SEED), prev=prev, scan_id="t2", mode="live")      # second scan does not list them
    removed = {c["target"] for c in r["changes"] if c["type"] == "removed_asset"}
    assert "legacy." + SEED not in removed and "old." + SEED in removed
    assert "seen in previous scan" in [a for a in r["assets"] if a["host"] == "legacy." + SEED][0]["sources"]


def test_bank_owned_lookalikes_are_not_alarms(monkeypatch):
    bank_ns = ["ns1.bank-dns.example", "ns2.bank-dns.example"]
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "10.0.0.1", "demobank.com": "10.0.0.1", "demobank-kyc.in": "10.6.6.6"},
              ns={SEED: bank_ns, "demobank.com": bank_ns, "demobank-kyc.in": ["ns1.other.example"]})
    src, _ = make_source(net, monkeypatch)
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    leads = {l["indicators"]["domains"][0]: l for l in r["threat_intel"]["leads"] if l["kind"] == "phishing"}
    assert leads["demobank.com"]["status"] == "Needs review" and leads["demobank.com"]["defensive_hint"]
    assert leads["demobank-kyc.in"]["status"] == "Lead"


def test_cloudflare_is_named_and_passive_environment_says_so(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "104.18.0.1"}, cname={"www." + SEED: "www.demo-bank.example.cdn.cloudflare.net"})
    net.a["www.demo-bank.example.cdn.cloudflare.net"] = "104.18.0.1"
    src, _ = make_source(net, monkeypatch)
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    assert any(v["name"] == "Cloudflare" and v["category"] == "CDN / WAF" for v in r["third_parties"])
    www = [a for a in r["assets"] if a["host"] == "www." + SEED][0]
    assert "no page fetched" in " ".join(www["env_cues"]) and www["env_confidence"] <= 0.3


def test_names_only_in_old_certificates_are_historical_not_assets(monkeypatch):
    names = ["www." + SEED, "netbanking." + SEED, "retired-app." + SEED, "old-promo." + SEED]
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "10.0.0.1", "netbanking." + SEED: "10.0.0.2"})
    src, _ = make_source(net, monkeypatch, crt=lambda p: httpx.Response(
        200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "\n".join(names)}]))
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    assets = {a["host"] for a in r["assets"]}
    assert {"www." + SEED, "netbanking." + SEED} <= assets
    assert not {"retired-app." + SEED, "old-promo." + SEED} & assets
    assert {"retired-app." + SEED, "old-promo." + SEED} <= {h["host"] for h in r["historical_names"]}
    assert r["summary"]["historical_names"] == 2


def test_every_own_name_gets_dns_even_beyond_the_page_cap(monkeypatch):
    names = [f"app{i}.{SEED}" for i in range(220)]
    net = Net(a={SEED: "10.0.0.1", **{n: "10.0.1.1" for n in names}})
    src, _ = make_source(net, monkeypatch, crt=lambda p: httpx.Response(
        200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "\n".join(names)}]))
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    apps = [a for a in r["assets"] if a["host"].startswith("app")]
    assert len(apps) == 220 and all(a["ip"] == "10.0.1.1" for a in apps)        # every one really looked up, not cut at 150


def test_dangling_cname_takeover_only_when_claimable(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "10.0.0.1"},
              cname={"old." + SEED: "old.demo-bank.example.cdn.cloudflare.net",          # not claimable
                     "docs." + SEED: "demobank.github.io",                               # claimable
                     "promo." + SEED: "promo.some-unknown-host.example"})                # unknown provider
    names = ["old." + SEED, "docs." + SEED, "promo." + SEED]
    src, _ = make_source(net, monkeypatch, crt=lambda p: httpx.Response(
        200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "\n".join(names)}]))
    real_resolver = src.resolver

    def resolver():
        res = real_resolver()

        def resolve(host):
            rec = res(host)
            if rec and rec.get("CNAME"):
                rec["CNAME_target_status"] = "NXDOMAIN"
            return rec
        resolve.q = res.q
        return resolve
    src.resolver = resolver
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    tk = {t["host"]: t for t in r["takeovers"]}
    assert "old." + SEED not in tk and "old." + SEED in {d["host"] for d in r["dangling_cnames"]}
    assert tk["docs." + SEED]["takeover_prone"] is True
    assert tk["promo." + SEED]["verify"] is True and "check whether" in [
        e for e in r["exposures"] if e["host"] == "promo." + SEED][0]["title"]


def test_only_a_real_nxdomain_counts(monkeypatch):
    """A DNS timeout must never be reported as 'returns NXDOMAIN'."""
    import dns.resolver
    answers = {"cdn-timeout.example": dns.resolver.LifetimeTimeout, "cdn-gone.example": dns.resolver.NXDOMAIN}

    class FakeRes:
        lifetime = 1

        def resolve(self, name, rtype):
            if rtype == "CNAME" and name.startswith(("a.", "b.")):
                tgt = "cdn-timeout.example" if name.startswith("a.") else "cdn-gone.example"
                return [type("R", (), {"to_text": lambda s, t=tgt: t + "."})()]
            if name in answers and rtype == "A":
                raise answers[name]()
            raise dns.resolver.NoAnswer()
    monkeypatch.setattr(dns.resolver, "Resolver", FakeRes)
    src = L.LiveSource(pause=0)
    src.dns_pause = 0
    res = src.resolver()
    assert "CNAME_target_status" not in res("a." + SEED) and "UNKNOWN" in res("a." + SEED)["CNAME_target_check"]
    assert res("b." + SEED)["CNAME_target_status"] == "NXDOMAIN"


def test_cert_spotter_pages_are_followed(monkeypatch):
    pages = {None: [{"id": str(i), "dns_names": [f"h{i}.{SEED}"]} for i in range(100)],
             "99": [{"id": str(i), "dns_names": [f"h{i}.{SEED}"]} for i in range(100, 150)]}
    net = Net(a={SEED: "10.0.0.1", **{f"h{i}.{SEED}": "10.0.2.1" for i in range(150)}})
    src, calls = make_source(net, monkeypatch,
                             crt=lambda p: httpx.Response(502, request=httpx.Request("GET", "https://crt.sh/")),
                             certspotter=lambda p: httpx.Response(200, request=httpx.Request("GET", "https://api.certspotter.com/"),
                                                                  json=pages.get(p.get("after"), [])))
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    assert calls["certspotter"] >= 2
    assert len([a for a in r["assets"] if a["host"].startswith("h")]) == 150
    assert any("150 certificates from 2 pages" in s for s in r["collection"]["certificate_search"])


def test_scans_from_an_older_version_are_a_baseline_not_hundreds_of_changes(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "10.0.0.1"})
    src, _ = make_source(net, monkeypatch)
    old = run(src, Scope.quick(SEED), scan_id="t1", mode="live")
    old["engine_version"] = "older"
    old["assets"] += [{**old["assets"][0], "host": f"ghost{i}.{SEED}"} for i in range(50)]
    src, _ = make_source(net, monkeypatch)
    r = run(src, Scope.quick(SEED), prev=old, scan_id="t2", mode="live")
    assert r["changes"] == [] and "older TRACE version" in r["baseline_note"]


def test_lab_demo_refreshes_an_outdated_scan_1(tmp_path, monkeypatch):
    from trace_easm import store, api
    monkeypatch.setattr(store, "DB", tmp_path / "t.db")
    s1 = api.lab_scan(1)
    s1["engine_version"] = "older"
    store.save_scan(s1, label="old")
    s2 = api.lab_scan(2)
    assert len(s2["changes"]) >= 3                     # planted changes still shown in the demo


def test_private_address_is_not_called_reachable_from_the_internet(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "203.0.113.10", "git-dev." + SEED: "10.20.30.40",
                 "uat." + SEED: "203.0.113.50"})
    names = ["www." + SEED, "git-dev." + SEED, "uat." + SEED]
    src, _ = make_source(net, monkeypatch, crt=lambda p: httpx.Response(
        200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "\n".join(names)}]))
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    f = {x["host"].split(".")[0]: x for x in r["findings"]}
    assert f["git-dev"]["kind"] == "internal_name_public_dns" and "private address 10.20.30.40" in f["git-dev"]["title"]
    assert f["uat"]["kind"] == "nonprod_public"                         # public address: really reachable
    assert r["summary"]["internal_ip_assets"] >= 1
    from trace_easm.util import is_internal_ip
    assert is_internal_ip("172.20.1.1") and not is_internal_ip("203.0.113.5") and not is_internal_ip("8.8.8.8")


def test_wildcard_dns_does_not_create_fake_assets(monkeypatch):
    names = ["www." + SEED, "netbanking." + SEED, "made-up-old-name." + SEED]
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "203.0.113.10", "netbanking." + SEED: "203.0.113.20"})
    src, _ = make_source(net, monkeypatch, crt=lambda p: httpx.Response(
        200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "\n".join(names)}]))
    real = src.resolver

    def wildcard_resolver():
        res = real()

        def resolve(host):
            rec = res(host)
            if rec is None and host.endswith("." + SEED):
                return {"A": ["203.0.113.99"], "status": "NOERROR"}     # *.demo-bank.example
            return rec
        resolve.q = res.q
        return resolve
    src.resolver = wildcard_resolver
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    assets = {a["host"] for a in r["assets"]}
    assert {"www." + SEED, "netbanking." + SEED} <= assets
    assert "made-up-old-name." + SEED not in assets
    assert SEED in r["collection"]["wildcard_dns"]
    assert any(h["host"] == "made-up-old-name." + SEED and "wildcard" in h["reason"] for h in r["historical_names"])
    # the common-name sweep must not invent assets either
    assert not any(a["host"].startswith(("mail.", "vpn.", "sso.")) for a in r["assets"])


def _with_dns_status(src, status, registered=None, nx_cname=()):
    """Give the fake resolver the exact-status helpers the live resolver has."""
    real = src.resolver

    def resolver():
        res = real()

        def resolve(host):
            rec = res(host)
            if rec and rec.get("CNAME") in nx_cname:
                rec["CNAME_target_status"] = "NXDOMAIN"
                rec["CNAME_target_domain_registered"] = registered(rec["CNAME"]) if registered else None
            return rec
        resolve.q = res.q
        resolve.status_of = status
        return resolve
    src.resolver = resolver
    return src


def test_cname_to_an_unregistered_misspelled_domain_is_a_real_takeover(monkeypatch):
    """Seen on the real AU scan: a CNAME into 'cloudfare.net' (misspelled Cloudflare)."""
    tgt = "remit-inward.demo-bank.example.cdn.cloudfare.net"
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "203.0.113.10"}, cname={"remit." + SEED: tgt})
    names = ["www." + SEED, "remit." + SEED]
    src, _ = make_source(net, monkeypatch, crt=lambda p: httpx.Response(
        200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "\n".join(names)}]))
    _with_dns_status(src, lambda h: "NXDOMAIN", registered=lambda n: False, nx_cname={tgt})
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    t = [x for x in r["takeovers"] if x["host"] == "remit." + SEED][0]
    assert t["unregistered_domain"] == "cloudfare.net" and t["takeover_prone"] and t["looks_like"] == "Cloudflare"
    f = [x for x in r["findings"] if x["host"] == "remit." + SEED][0]
    assert "unregistered domain cloudfare.net" in f["title"] and "misspelling of Cloudflare" in f["title"]
    v = [x for x in r["third_parties"] if x["name"] == "cloudfare.net"][0]
    assert v["risk"] == "Critical" and v["verification"] == "Confirmed from DNS"


def test_registered_but_missing_target_stays_verify(monkeypatch):
    tgt = "remit.demo-bank.example.cdn.cloudfare.net"
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "203.0.113.10"}, cname={"remit." + SEED: tgt})
    src, _ = make_source(net, monkeypatch, crt=lambda p: httpx.Response(
        200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "remit." + SEED}]))
    _with_dns_status(src, lambda h: "NXDOMAIN", registered=lambda n: True, nx_cname={tgt})
    r = run(src, Scope.quick(SEED), scan_id="t", mode="live")
    t = [x for x in r["takeovers"] if x["host"] == "remit." + SEED][0]
    assert not t.get("unregistered_domain") and t["verify"] and t["looks_like"] == "Cloudflare"
    # Not proven claimable: the vendor is High and marked for verification, never Critical (jury feedback).
    v = [x for x in r["third_parties"] if x["name"] == "cloudfare.net"][0]
    assert v["risk"] == "High" and v["verification"] == "Needs verification"
    assert any(b[0] == "Possible takeover" for b in v["risk_basis"]) and v["risk_basis"][-1][0] == "Result"


def test_dns_timeout_does_not_remove_a_known_asset(monkeypatch):
    net = Net(a={SEED: "10.0.0.1", "www." + SEED: "203.0.113.10", "agri." + SEED: "203.0.113.30", "gone." + SEED: "203.0.113.31"})
    names = ["www." + SEED, "agri." + SEED, "gone." + SEED]
    crt = lambda p: httpx.Response(200, request=httpx.Request("GET", "https://crt.sh/"), json=[{"id": 1, "name_value": "\n".join(names)}])
    src, _ = make_source(net, monkeypatch, crt=crt)
    prev = run(src, Scope.quick(SEED), scan_id="t1", mode="live")
    del net.a["agri." + SEED], net.a["gone." + SEED]
    src, _ = make_source(net, monkeypatch, crt=crt)
    _with_dns_status(src, lambda h: "UNKNOWN (LifetimeTimeout)" if h.startswith("agri.") else "NXDOMAIN")
    r = run(src, Scope.quick(SEED), prev=prev, scan_id="t2", mode="live")
    assets = {a["host"]: a for a in r["assets"]}
    removed = {c["target"] for c in r["changes"] if c["type"] == "removed_asset"}
    assert "agri." + SEED in assets and assets["agri." + SEED]["dns_unconfirmed"] and "agri." + SEED not in removed
    assert "gone." + SEED in removed and "gone." + SEED not in assets


def test_domain_registration_check_uses_real_dns_answers(monkeypatch):
    import dns.resolver

    class FakeRes:
        lifetime = 1

        def resolve(self, name, rtype):
            assert rtype == "NS"
            if name == "cloudfare.net":
                raise dns.resolver.NXDOMAIN()
            if name == "slow-dns.example":
                raise dns.resolver.LifetimeTimeout()
            return ["ns1"]
    monkeypatch.setattr(dns.resolver, "Resolver", FakeRes)
    src = L.LiveSource(pause=0)
    src.dns_pause = 0
    reg = src.resolver().domain_registered
    assert reg("x.cdn.cloudfare.net") is False and reg("x.cloudflare.net") is True and reg("a.slow-dns.example") is None


def test_naming_an_unclassified_vendor_is_not_a_new_vendor():
    """Seen on the real AU scan: adobe.com became 'Adobe' after a catalogue update."""
    from trace_easm.engines.diff import diff
    base = {"assets": [], "technologies": [], "cves": [], "apis": [], "threat_intel": {"leads": []}}
    prev = {**base, "third_parties": [{"name": "adobe.com", "domain": "adobe.com"}]}
    cur = {**base, "third_parties": [{"name": "Adobe", "domain": "adobe.com"}, {"name": "Zoho", "domain": "zohohost.in"}]}
    news = [c["detail"] for c in diff(prev, cur) if c["type"] == "new_third_party"]
    assert news == ["New third party: Zoho"]