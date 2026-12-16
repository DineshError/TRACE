"""Build the Acme Lab dataset: raw observations for two scans plus ground truth.

Acme Lab is a fictional organisation on the reserved .example domain. The
observations below are what TRACE's collectors would record (certificate
transparency, DNS, RDAP, HTTP, banners, JavaScript, archived URLs and
authorised in-scope probes). The ground truth is written by hand, separately
from the engines, so the benchmark can measure them.

Run:  python lab/generate_lab.py
"""
import copy
import json
import zlib
from pathlib import Path

OUT = Path(__file__).parent / "acme_lab"
APEX = "acme-lab.example"
GA = "G-ACME1234"
FAV = 1182734491          # mmh3 hash of the Acme favicon
ACME_NET = "198.51.100."  # ASN 64500 ACME-LAB-NET
CDN_NET = "203.0.113."    # ASN 64510 CLOUDEDGE (shared with unrelated sites)
SAAS_NET = "192.0.2."     # ASN 64520 assorted SaaS
BAD_NET = "100.64.9."     # ASN 64999 bulk hosting

def h(name):
    return f"{name}.{APEX}"

# ---------------------------------------------------------------- hosts
# Each host: what the collectors see. Truth fields are prefixed with t_.
HOSTS = {
    # --- known inventory (seeds) -------------------------------------
    h("www"): dict(ip=CDN_NET + "10", cname="acme.cloudedge.example", title="Acme Lab | Home",
        server="nginx/1.18.0 (Ubuntu)", pkg="nginx 1.18.0-6ubuntu14.4", body="Welcome to Acme Lab. Banking-grade analytics for modern finance teams.",
        scripts=["https://polyfill-cdn.example/v3/polyfill.min.js", "https://tags.metricshub.example/gtag.js"],
        t_env="Production", seed=True),
    h("portal"): dict(ip=ACME_NET + "20", title="Acme Lab Customer Portal - Sign in", server="nginx/1.18.0 (Ubuntu)",
        pkg="nginx 1.18.0-6ubuntu14.4", body="Sign in to your Acme Lab customer portal to view statements and accounts.",
        scripts=["/static/jquery-3.4.1.min.js", "/static/app.bundle.js", "https://polyfill-cdn.example/v3/polyfill.min.js",
                 "https://widget.supportdesk.example/loader.js", "https://js.paygate.example/v2/checkout.js"],
        t_env="Production", seed=True),
    h("api"): dict(ip=CDN_NET + "11", cname="acme-api.cloudedge.example", title="", server="", powered="Express",
        body='{"service":"acme-api","status":"ok"}', pkg_js="express@4.17.1", t_env="Production", seed=True),
    h("shop"): dict(ip=ACME_NET + "22", title="Acme Lab Store", server="Apache/2.4.57 (Debian)", pkg="apache2 2.4.57-2",
        body="Buy Acme Lab analytics licences and training.", scripts=["https://js.paygate.example/v2/checkout.js"],
        t_env="Production", seed=True),
    h("docs"): dict(ip=CDN_NET + "12", cname="acme-docs.cloudedge.example", title="Acme Lab Documentation",
        server="CloudEdge", body="Product documentation for Acme Lab analytics.", t_env="Production", seed=True),
    h("status"): dict(ip=ACME_NET + "24", title="Acme Lab Status", server="nginx/1.18.0 (Ubuntu)", pkg="nginx 1.18.0-6ubuntu14.4",
        body="All systems operational.", t_env="Production", seed=True),
    h("auth"): dict(ip=ACME_NET + "25", title="Acme Lab Single Sign-On", server="nginx/1.18.0 (Ubuntu)", pkg="nginx 1.18.0-6ubuntu14.4",
        body="Sign in with your Acme Lab account.", t_env="Production", seed=True),
    # --- shadow, production ------------------------------------------
    h("developers"): dict(ip=CDN_NET + "13", cname="acme-dev-portal.cloudedge.example", title="Acme Lab Developers",
        server="CloudEdge", body="API reference, SDKs and guides for building on the Acme Lab platform. Get your production API key.",
        t_env="Production"),
    h("reports"): dict(ip=ACME_NET + "30", title="Acme Lab Quarterly Reports", server="Apache/2.4.57 (Debian)", pkg="apache2 2.4.57-2",
        body="Download quarterly analytics reports for Acme Lab customers.", t_env="Production"),
    h("promo"): dict(ip=None, cname="acme-promo.promopages.example", cname_nx=True, title=None, t_env="Production",
        archive=["https://promo.acme-lab.example/spring-campaign"]),
    "www.acme-legacy.example": dict(ip=ACME_NET + "40", title="Acme Lab (archive site)", server="Apache/2.4.38 (Debian)",
        generator="WordPress 5.8", body="Acme Lab news archive. This site is no longer updated. Visit www.acme-lab.example.",
        legacy_marker="custdb-prod.internal", t_env="Production", ga=True, apex="acme-legacy.example"),
    # --- shadow, non-production --------------------------------------
    h("uat-api"): dict(ip=ACME_NET + "50", title="Acme API (UAT)", server="Apache/2.4.49 (Unix)", robots_noindex=True,
        body='{"service":"acme-api","env":"uat","status":"ok"} UAT environment for acme-api. Credentials: prod-cred-alias custdb-prod.internal',
        twin_of=h("api"), legacy_marker="custdb-prod.internal", t_env="UAT"),
    h("uat-portal"): dict(ip=ACME_NET + "51", title="Acme Lab Customer Portal - Sign in [UAT]", server="nginx/1.14.0 (Ubuntu)",
        pkg="nginx 1.14.0-0ubuntu1.7", robots_noindex=True,
        body="Sign in to your Acme Lab customer portal to view statements and accounts. UAT build 2026.11",
        scripts=["/static/jquery-3.4.1.min.js", "/static/app.bundle.js"], t_env="UAT"),
    h("dev-payments"): dict(ip=ACME_NET + "52", title="Acme Payments (DEV)", server="Werkzeug/2.2.2 Python/3.10.12",
        body="Debugger active. Acme payments service development build. DATABASE_HOST=custdb-prod.internal",
        debug=True, scripts=["https://js.paygate.example/v2/checkout.js"], legacy_marker="custdb-prod.internal", t_env="Development"),
    h("staging-shop"): dict(ip=ACME_NET + "53", title="Acme Lab Store - staging", server="Apache-Coyote/1.1",
        tomcat="9.0.30", body="Staging store. Buy Acme Lab analytics licences and training. <!-- error page: HTTP Status 404 - Not Found. Apache Tomcat/9.0.30 -->", robots_noindex=True,
        ports=[443, 8080], t_env="UAT"),
    h("qa-auth"): dict(ip=ACME_NET + "54", title="Grafana", server="", grafana="8.3.0",
        body="Grafana login. QA monitoring for Acme Lab single sign-on tests.", ports=[443, 3000], t_env="QA"),
    h("sandbox"): dict(ip=ACME_NET + "55", title="Apache2 Ubuntu Default Page: It works", server="Apache/2.4.52 (Ubuntu)",
        pkg="apache2 2.4.52-1ubuntu4.7", banner22="SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10",
        body="This is the default welcome page used to test the correct operation of the Apache2 server. sandbox",
        ports=[22, 443], t_env="Sandbox"),
    h("test-api"): dict(ip=ACME_NET + "56", title="", server="", body='{"status":"UP"} Spring Boot actuator test environment',
        spring="5.3.17", boot_jar=True, t_env="Testing"),
}

# Hosts that exist in DNS but never got a public certificate.
HIDDEN = {
    h("qa-portal"): dict(ip=ACME_NET + "60", title="Acme Lab Customer Portal - QA", server="nginx/1.18.0 (Ubuntu)",
        pkg="nginx 1.18.0-6ubuntu14.4", body="QA build. Sign in to your Acme Lab customer portal.", t_env="QA"),
    h("staging-api"): dict(ip=ACME_NET + "61", title="", server="", powered="Express",
        body='{"service":"acme-api","env":"staging","status":"ok"}', pkg_js="express@4.17.1", t_env="UAT"),
    h("dev-api"): dict(ip=ACME_NET + "62", title="", server="", powered="Express",
        body='{"service":"acme-api","env":"dev","status":"ok"}', pkg_js="express@4.17.1", t_env="Development"),
}

# Unrelated sites that surface in a CT keyword search for "acme".
DECOYS = {
    "www.acme-labs.example": dict(ip=CDN_NET + "80", cname="acmelabs.cloudedge.example", title="Acme Labs Robotics",
        server="CloudEdge", body="Industrial robotics from Acme Labs GmbH.", ga_id="G-ROBO7781", reg="Acme Labs GmbH"),
    "portal.acme-lab-login.example": dict(ip=BAD_NET + "7", title="Acme Lab Customer Portal - Sign in", server="nginx",
        body="Sign in to your Acme Lab customer portal to view statements and accounts.", favicon=FAV, ga_id=None,
        reg="Privacy Service", lookalike=True),
    "shop.acmeglobal.example": dict(ip=CDN_NET + "81", title="Acme Global Shop", server="CloudEdge",
        body="Office supplies from Acme Global.", ga_id="G-GLOB2201", reg="Acme Global Inc",
        scripts=["https://polyfill-cdn.example/v3/polyfill.min.js"]),
    "careers.acmelab-jobs.example": dict(ip=SAAS_NET + "40", cname="acmelabjobs.recruitly.example", title="Careers at AcmeLab Jobs",
        server="Recruitly", body="Recruitment agency listing jobs at many companies.", ga_id="G-RECR0098", reg="Recruitly Ltd"),
    "api.acme-labs.example": dict(ip=CDN_NET + "82", title="", server="CloudEdge", body='{"service":"robots-api"}',
        ga_id=None, reg="Acme Labs GmbH"),
    "acmelab.example": dict(ip=SAAS_NET + "41", title="Domain parked", server="ParkingCo", body="This domain may be for sale.",
        ga_id=None, reg="Domain Holdings LLC"),
    "mail.acme-labs.example": dict(ip=CDN_NET + "83", title="Webmail", server="CloudEdge", body="Acme Labs webmail.",
        ga_id=None, reg="Acme Labs GmbH"),
    "labs-acme.example": dict(ip=SAAS_NET + "42", title="Labs Acme Blog", server="nginx", body="Personal blog about chemistry labs.",
        ga_id="G-BLOG5544", reg="Private person"),
    "uat.acmeglobal.example": dict(ip=CDN_NET + "84", title="Acme Global UAT", server="CloudEdge", body="Acme Global UAT site.",
        ga_id="G-GLOB2201", reg="Acme Global Inc"),
    "status.acme-labs.example": dict(ip=CDN_NET + "85", title="Acme Labs status", server="CloudEdge", body="Robots API status.",
        ga_id=None, reg="Acme Labs GmbH"),
}

VENDOR_DOMAINS = {
    "cloudedge.example": "CloudEdge CDN", "polyfill-cdn.example": "polyfill-cdn", "supportdesk.example": "SupportDesk",
    "paygate.example": "PayGate", "promopages.example": "PromoPages", "metricshub.example": "MetricsHub",
    "mailrelay.example": "MailRelay", "dnshost.example": "DNSHost", "recruitly.example": "Recruitly",
}

def asn_of(ip):
    if ip is None:
        return None
    if ip.startswith(ACME_NET):
        return {"asn": 64500, "org": "ACME-LAB-NET", "prefix": ACME_NET + "0/24"}
    if ip.startswith(CDN_NET):
        return {"asn": 64510, "org": "CLOUDEDGE", "prefix": CDN_NET + "0/24"}
    if ip.startswith(SAAS_NET):
        return {"asn": 64520, "org": "SAAS-HOSTING", "prefix": SAAS_NET + "0/24"}
    return {"asn": 64999, "org": "BULK-HOSTING", "prefix": BAD_NET + "0/24"}

def http_record(host, s, owned):
    headers = {}
    if s.get("server"):
        headers["Server"] = s["server"]
    if s.get("powered"):
        headers["X-Powered-By"] = s["powered"]
    if s.get("cname", "").endswith("cloudedge.example"):
        headers["Via"] = "1.1 cloudedge"
    if s.get("grafana"):
        headers["X-Grafana-Version"] = s["grafana"]
    body = s.get("body", "")
    html = f"<html><head><title>{s.get('title') or ''}</title>"
    if s.get("generator"):
        html += f'<meta name="generator" content="{s["generator"]}">'
    if owned or s.get("ga"):
        html += f'<script>gtag("config","{GA}")</script>'
    elif s.get("ga_id"):
        html += f'<script>gtag("config","{s["ga_id"]}")</script>'
    for src in s.get("scripts", []):
        html += f'<script src="{src}"></script>'
    html += f"</head><body>{body}</body></html>"
    fav = FAV if (owned or s.get("favicon") == FAV) else (zlib.crc32(host.encode()) % 10**9)
    if s.get("cname_nx"):
        return None
    rec = {"status": 200, "headers": headers, "title": s.get("title") or "", "html": html, "favicon_mmh3": fav,
           "robots": "User-agent: *\nDisallow: /" if s.get("robots_noindex") else "User-agent: *\nAllow: /",
           "scripts": s.get("scripts", [])}
    return rec

def build_scan(include_new=False, nginx_upgrade=False):
    obs = {"org": "Acme Lab", "observed_at": None, "ct": [], "dns": {}, "rdap": {}, "asn": {}, "http": {},
           "js": {}, "banners": {}, "ports": {}, "archive": [], "probes": {}}
    hosts = copy.deepcopy(HOSTS)
    if include_new:
        hosts[h("uat2")] = dict(ip=ACME_NET + "57", title="Acme Lab Customer Portal - Sign in [UAT2]", server="nginx/1.18.0 (Ubuntu)",
            pkg="nginx 1.18.0-6ubuntu14.4", robots_noindex=True,
            body="Sign in to your Acme Lab customer portal to view statements and accounts. UAT2 build", t_env="UAT")
        hosts[h("www")]["scripts"] = hosts[h("www")]["scripts"] + ["https://cdn.chatbubble.example/widget.js"]
    if nginx_upgrade:
        hosts[h("uat-portal")]["server"] = "nginx/1.18.0 (Ubuntu)"
        hosts[h("uat-portal")]["pkg"] = "nginx 1.18.0-6ubuntu14.4"
    # Certificates: one wildcard-free cert per group, as real CT logs show.
    certs = [
        [APEX, h("www")], [h("portal"), h("auth")], [h("api"), h("uat-api")], [h("shop"), h("staging-shop")],
        [h("docs"), h("developers")], [h("status")], [h("reports")], [h("promo")], [h("uat-portal")],
        [h("dev-payments")], [h("qa-auth")], [h("sandbox")], [h("test-api")], ["www.acme-legacy.example", "acme-legacy.example"],
    ]
    if include_new:
        certs.append([h("uat2")])
    for i, sans in enumerate(certs):
        obs["ct"].append({"id": f"ct-{i+1:03d}", "sans": sans, "issuer": "R11 Let's Encrypt", "not_before": "2026-10-01"})
    for i, (host, d) in enumerate(DECOYS.items()):
        obs["ct"].append({"id": f"ct-d{i+1:02d}", "sans": [host], "issuer": "R10 Let's Encrypt", "not_before": "2026-09-12"})
    all_owned = {**hosts, **HIDDEN}
    for host, s in all_owned.items():
        rec = {"A": [s["ip"]] if s.get("ip") else [], "status": "NOERROR"}
        if s.get("cname"):
            rec["CNAME"] = s["cname"]
            if s.get("cname_nx"):
                rec["CNAME_target_status"] = "NXDOMAIN"
        obs["dns"][host] = rec
        if s.get("ip"):
            obs["asn"][s["ip"]] = asn_of(s["ip"])
        r = http_record(host, s, owned=True)
        if r:
            obs["http"][host] = r
        if s.get("banner22"):
            obs["banners"][host] = {"22": s["banner22"]}
        if s.get("ports"):
            obs["ports"][host] = s["ports"]
        obs["archive"] += s.get("archive", [])
    for host, s in DECOYS.items():
        obs["dns"][host] = {"A": [s["ip"]], "status": "NOERROR", **({"CNAME": s["cname"]} if s.get("cname") else {})}
        obs["asn"][s["ip"]] = asn_of(s["ip"])
        obs["http"][host] = http_record(host, s, owned=False)
    obs["dns"][APEX] = {"A": [CDN_NET + "10"], "MX": ["mx1.mailrelay.example"], "NS": ["ns1.dnshost.example", "ns2.dnshost.example"],
                        "TXT": ["v=spf1 include:_spf.mailrelay.example include:spf.metricshub.example -all", "trace-verify=acme-7f3a91"],
                        "status": "NOERROR"}
    obs["dns"]["acme-legacy.example"] = {"A": [ACME_NET + "40"], "MX": ["mx1.mailrelay.example"], "NS": ["ns1.dnshost.example"], "status": "NOERROR"}
    obs["rdap"] = {APEX: {"registrant_org": "Acme Lab Pvt Ltd", "ns": ["ns1.dnshost.example"]},
                   "acme-legacy.example": {"registrant_org": "Acme Lab Pvt Ltd", "ns": ["ns1.dnshost.example"]}}
    for host, s in DECOYS.items():
        apex = ".".join(host.split(".")[-2:])
        obs["rdap"][apex] = {"registrant_org": s["reg"], "ns": ["ns1.otherdns.example"]}
    # JavaScript bundles: API endpoints the front end calls.
    obs["js"]["https://portal.acme-lab.example/static/app.bundle.js"] = (
        'fetch("https://api.acme-lab.example/v2/customers");fetch("https://api.acme-lab.example/v2/statements");'
        'fetch("https://api.acme-lab.example/v1/accounts?api_key="+k);'
        'var gql="https://uat-api.acme-lab.example/graphql";$("#name").text(user.name);')
    obs["js"]["https://portal.acme-lab.example/static/jquery-3.4.1.min.js"] = "/*! jQuery v3.4.1 | (c) JS Foundation */"
    obs["js"]["https://uat-portal.acme-lab.example/static/app.bundle.js"] = obs["js"]["https://portal.acme-lab.example/static/app.bundle.js"]
    obs["js"]["https://uat-portal.acme-lab.example/static/jquery-3.4.1.min.js"] = "/*! jQuery v3.4.1 | (c) JS Foundation */"
    obs["archive"] += ["https://portal.acme-lab.example/soap/ClaimsService?wsdl", "https://api.acme-lab.example/v1/accounts",
                       "https://shop.acme-lab.example/checkout"]
    # Authorised in-scope probes (the scope file allows active checks on these hosts).
    obs["probes"] = {
        h("uat-api"): {"/cgi-bin/.%2e/.%2e/etc/passwd": {"status": 200, "body": "root:x:0:0:root:/root:/bin/bash"},
                       "/graphql": {"status": 200, "body": '{"data":{"__schema":{"queryType":{"name":"Query"}}}}'}},
        h("dev-payments"): {"/swagger.json": {"status": 200, "body": '{"openapi":"3.0.0","info":{"version":"0.9"},"paths":{"/charge":{},"/refund":{}}}'},
                            "/console": {"status": 200, "body": "Werkzeug Debugger console"}},
        h("api"): {"/openapi.json": {"status": 200, "body": '{"openapi":"3.0.0","info":{"version":"2.0"},"paths":{"/v2/customers":{"get":{"security":[{"oauth2":[]}]}},"/v2/statements":{"get":{"security":[{"oauth2":[]}]}}}}'}},
        h("portal"): {"/soap/ClaimsService?wsdl": {"status": 200, "body": '<definitions name="ClaimsService" version="1.2"><binding><http:basic/></binding></definitions>'}},
        h("test-api"): {"/actuator/env": {"status": 200, "body": '{"activeProfiles":["test"],"java.version":"17.0.2","packaging":"jar"}'}},
        h("qa-auth"): {"/public/plugins/alertlist/../../../../../../../etc/passwd": {"status": 200, "body": "root:x:0:0:root"}},
        h("staging-shop"): {},
    }
    return obs

def ground_truth():
    owned = list(HOSTS) + list(HIDDEN)
    env = {k: v["t_env"] for k, v in {**HOSTS, **HIDDEN}.items()}
    return {
        "note": "Written by hand from the lab design, independently of the engines. Staging hosts are labelled UAT (pre-production), matching the six environment classes in the brief. dev-payments has no multipart endpoint, so CVE-2023-25577 does not apply even though the version matches.",
        "owned_hosts": sorted(owned),
        "seed_inventory": sorted(k for k, v in HOSTS.items() if v.get("seed")),
        "hidden_hosts": sorted(HIDDEN),
        "decoys": sorted(DECOYS),
        "lookalikes": ["portal.acme-lab-login.example"],
        "environment": env,
        "prod_twins": {h("uat-api"): h("api"), h("uat-portal"): h("portal"), h("staging-shop"): h("shop"), h("qa-portal"): h("portal"),
                       h("staging-api"): h("api"), h("dev-api"): h("api")},
        "technology": {
            h("www"): [["nginx", "1.18.0"]], h("portal"): [["nginx", "1.18.0"], ["jquery", "3.4.1"]], h("api"): [["express", None]],
            h("shop"): [["apache_http_server", "2.4.57"]], h("status"): [["nginx", "1.18.0"]], h("auth"): [["nginx", "1.18.0"]],
            h("reports"): [["apache_http_server", "2.4.57"]], "www.acme-legacy.example": [["apache_http_server", "2.4.38"], ["wordpress", "5.8"]],
            h("uat-api"): [["apache_http_server", "2.4.49"]], h("uat-portal"): [["nginx", "1.14.0"], ["jquery", "3.4.1"]],
            h("dev-payments"): [["werkzeug", "2.2.2"]], h("staging-shop"): [["tomcat", "9.0.30"]], h("qa-auth"): [["grafana", "8.3.0"]],
            h("sandbox"): [["apache_http_server", "2.4.52"], ["openssh", "8.9p1"]], h("test-api"): [["spring_framework", None]],
            h("qa-portal"): [["nginx", "1.18.0"]], h("staging-api"): [["express", None]], h("dev-api"): [["express", None]],
        },
        "cve_applicable": {
            "CVE-2021-41773@" + h("uat-api"): True, "CVE-2021-42013@" + h("uat-api"): True,
            "CVE-2021-43798@" + h("qa-auth"): True, "CVE-2022-21661@www.acme-legacy.example": True,
            "CVE-2023-25577@" + h("dev-payments"): False, "CVE-2021-23017@" + h("uat-portal"): True,
            "CVE-2021-23017@" + h("www"): False, "CVE-2021-23017@" + h("portal"): False, "CVE-2021-23017@" + h("status"): False,
            "CVE-2021-23017@" + h("auth"): False, "CVE-2021-23017@" + h("qa-portal"): False,
            "CVE-2020-11022@" + h("portal"): False, "CVE-2020-11022@" + h("uat-portal"): False,
            "CVE-2023-38408@" + h("sandbox"): False, "CVE-2023-48795@" + h("sandbox"): False,
            "CVE-2020-1938@" + h("staging-shop"): False, "CVE-2022-22965@" + h("test-api"): False,
        },
        "apis": {
            "https://api.acme-lab.example/v2/customers": {"type": "REST", "documented": True},
            "https://api.acme-lab.example/v2/statements": {"type": "REST", "documented": True},
            "https://api.acme-lab.example/v1/accounts": {"type": "REST", "documented": False},
            "https://uat-api.acme-lab.example/graphql": {"type": "GraphQL", "documented": False},
            "https://portal.acme-lab.example/soap/ClaimsService": {"type": "SOAP", "documented": True},
            "https://dev-payments.acme-lab.example/charge": {"type": "REST", "documented": True},
            "https://dev-payments.acme-lab.example/refund": {"type": "REST", "documented": True},
        },
        "third_parties": sorted(["CloudEdge CDN", "polyfill-cdn", "SupportDesk", "PayGate", "PromoPages", "MetricsHub", "MailRelay", "DNSHost"]),
        "takeover": [h("promo")],
        "changes_scan2": {"new_hosts": [h("uat2")], "new_third_parties": ["ChatBubble"],
                          "version_changes": [h("uat-portal")]},
    }

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    s1 = build_scan()
    s1["observed_at"] = "2026-12-14T10:14:00Z"
    s2 = build_scan(include_new=True, nginx_upgrade=True)
    s2["observed_at"] = "2026-12-15T10:14:00Z"
    (OUT / "scan_1.json").write_text(json.dumps(s1, indent=1))
    (OUT / "scan_2.json").write_text(json.dumps(s2, indent=1))
    (OUT / "ground_truth.json").write_text(json.dumps(ground_truth(), indent=1))
    print("wrote", OUT)

if __name__ == "__main__":
    main()
