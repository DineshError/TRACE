"""Technology and version detection with evidence and confidence."""
from __future__ import annotations

import json
import re

from ..models import ev

CPE = {"nginx": "f5:nginx", "apache_http_server": "apache:http_server", "werkzeug": "palletsprojects:werkzeug",
       "tomcat": "apache:tomcat", "grafana": "grafana:grafana", "wordpress": "wordpress:wordpress", "jquery": "jquery:jquery",
       "openssh": "openbsd:openssh", "express": "expressjs:express", "spring_framework": "vmware:spring_framework",
       "python": "python:python", "php": "php:php", "iis": "microsoft:internet_information_services",
       "aspnet": "microsoft:asp.net"}
NAMES = {"nginx": "nginx", "apache_http_server": "Apache HTTP Server", "werkzeug": "Werkzeug", "tomcat": "Apache Tomcat",
         "grafana": "Grafana", "wordpress": "WordPress", "jquery": "jQuery", "openssh": "OpenSSH", "express": "Express",
         "spring_framework": "Spring Framework", "python": "Python", "cloudedge": "CloudEdge CDN",
         "php": "PHP", "iis": "Microsoft IIS", "aspnet": "ASP.NET"}

# (source, regex, product, version group, distro group, confidence)
HEADER_RULES = [
    ("Server", r"nginx/(\d+\.\d+\.\d+)(?:\s*\((\w+)\))?", "nginx", 1, 2, 0.95),
    ("Server", r"Apache/(\d+\.\d+\.\d+)(?:\s*\(([\w ]+)\))?", "apache_http_server", 1, 2, 0.95),
    ("Server", r"Werkzeug/(\d+\.\d+\.\d+)", "werkzeug", 1, None, 0.95),
    ("Server", r"Python/(\d+\.\d+\.\d+)", "python", 1, None, 0.9),
    ("Server", r"Apache-Coyote", "tomcat", None, None, 0.7),
    ("Server", r"Microsoft-IIS/(\d+\.\d+)", "iis", 1, None, 0.95),
    ("X-Powered-By", r"PHP/(\d+\.\d+\.\d+)", "php", 1, None, 0.95),
    ("X-Powered-By", r"ASP\.NET", "aspnet", None, None, 0.85),
    ("X-AspNet-Version", r"(\d+\.\d+\.\d+)", "aspnet", 1, None, 0.95),
    ("Server", r"CloudEdge", "cloudedge", None, None, 0.9),
    ("X-Grafana-Version", r"(\d+\.\d+\.\d+)", "grafana", 1, None, 0.95),
    ("X-Powered-By", r"Express", "express", None, None, 0.85),
]
BODY_RULES = [
    (r'<meta name="generator" content="WordPress (\d+\.\d+(?:\.\d+)?)"', "wordpress", 0.9, "html meta generator"),
    (r"Apache Tomcat/(\d+\.\d+\.\d+)", "tomcat", 0.9, "default error page"),
    (r'"buildInfo":\{[^{}]*?"version":"(\d+\.\d+\.\d+)"', "grafana", 0.9, "Grafana page boot data"),
    (r"Grafana login", "grafana", 0.6, "page text"),
    (r"Spring Boot actuator", "spring_framework", 0.6, "page text"),
]


def detect(host: str, obs: dict) -> list[dict]:
    at = obs["observed_at"]
    http = obs["http"].get(host) or {}
    found: dict[str, dict] = {}

    def add(product, version, conf, evidence, distro=None, build=None):
        cur = found.get(product)
        if cur and (cur["version"] and not version or cur["confidence"] >= conf and (cur["version"] or not version)):
            cur["evidence"].append(evidence)
            return
        found[product] = {"host": host, "product": product, "name": NAMES.get(product, product), "version": version,
                          "distro": distro, "build": build, "confidence": conf,
                          "cpe": f"cpe:2.3:a:{CPE[product]}:{version or '*'}" if product in CPE else None,
                          "evidence": (cur["evidence"] if cur else []) + [evidence]}

    for hdr, rx, prod, vg, dg, conf in HEADER_RULES:
        hdrs = {k.lower(): v for k, v in (http.get("headers") or {}).items()}
        val = hdrs.get(hdr.lower())
        if not val:
            continue
        m = re.search(rx, val)
        if m:
            add(prod, m.group(vg) if vg else None, conf, ev("http_header", f"{hdr}: {val}", at),
                distro=m.group(dg) if dg and m.lastindex and m.lastindex >= dg else None)
    html = http.get("html", "")
    for rx, prod, conf, src in BODY_RULES:
        m = re.search(rx, html)
        if m:
            add(prod, m.group(1) if m.groups() else None, conf, ev(src, m.group(0), at))
    for s in http.get("scripts", []):
        m = re.search(r"jquery[-.](\d+\.\d+\.\d+)(?:\.min)?\.js", s, re.I)
        if m:
            add("jquery", m.group(1), 0.85, ev("script_path", s, at))
    for url, body in obs.get("js", {}).items():
        if f"//{host}/" in url:
            m = re.search(r"jQuery v(\d+\.\d+\.\d+)", body)
            if m:
                add("jquery", m.group(1), 0.95, ev("javascript_banner", f"{url}: {m.group(0)}", at))
    for port, banner in (obs.get("banners", {}).get(host) or {}).items():
        m = re.search(r"OpenSSH_(\S+)(?:\s+(\S+))?", banner)
        if m:
            add("openssh", m.group(1), 0.95, ev(f"tcp_banner:{port}", banner, at),
                distro=(m.group(2) or "").split("-")[0] or None, build=f"{m.group(1)} {m.group(2) or ''}".strip())
    for path, res in (obs.get("probes", {}).get(host) or {}).items():
        if "actuator" in path and res.get("status", 500) < 400:
            # A real Spring Boot actuator answers with JSON such as {"status":"UP"}. Many web apps
            # (Grafana, single-page apps) answer every path with their normal HTML page and status 200,
            # which must not count as Spring.
            try:
                body = json.loads(res.get("body") or "")
            except ValueError:
                body = None
            if isinstance(body, dict) and ("status" in body or "_links" in body):
                add("spring_framework", None, 0.8, ev("authorised_probe", f"GET {path} -> {res['status']} {res['body'][:80]}", at))
    out = []
    for t in found.values():
        t["confidence"] = round(min(0.99, t["confidence"] + 0.03 * (len(t["evidence"]) - 1)), 3)
        out.append(t)
    return out
