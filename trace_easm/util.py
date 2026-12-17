from __future__ import annotations

import re
from urllib.parse import urlparse

ENV_TOKENS = {"dev": "Development", "develop": "Development", "uat": "UAT", "staging": "UAT", "stg": "UAT",
              "preprod": "UAT", "qa": "QA", "test": "Testing", "tst": "Testing", "sandbox": "Sandbox", "sbx": "Sandbox"}


TWO_LEVEL = {"bank.in", "fin.in", "firm.in", "gen.in", "ind.in", "edu.in", "res.in", "co.in", "net.in", "org.in", "gov.in", "ac.in", "co.uk", "org.uk", "ac.uk", "gov.uk",
             "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.sg", "com.br", "co.za"}


def apex_of(host: str) -> str:
    """Registrable domain. Good enough for single-label suffixes such as .example;
    a production build should use the Public Suffix List."""
    parts = host.lower().rstrip(".").split(".")
    if len(parts) >= 3 and ".".join(parts[-2:]) in TWO_LEVEL:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else host


def first_label(host: str) -> str:
    return host.split(".")[0]


def label_tokens(host: str) -> list[str]:
    return [t for t in re.split(r"[-_.0-9]+", first_label(host).lower()) if t]


def host_of(url: str) -> str:
    return (urlparse(url).hostname or "").lower()


def vkey(v: str) -> list:
    """Sortable key for version strings like 1.18.0, 8.9p1, 2.4.49."""
    out = []
    for tok in re.findall(r"\d+|[a-z]+", str(v).lower()):
        out.append((1, int(tok)) if tok.isdigit() else (0, tok))
    return out


def vcmp(a: str, b: str) -> int:
    ka, kb = vkey(a), vkey(b)
    n = max(len(ka), len(kb))
    ka += [(1, 0)] * (n - len(ka))
    kb += [(1, 0)] * (n - len(kb))
    return (ka > kb) - (ka < kb)


def in_range(v: str, lo: str, hi: str) -> bool:
    return vcmp(v, lo) >= 0 and vcmp(v, hi) <= 0


def text_of(http: dict) -> str:
    html = http.get("html", "")
    body = re.sub(r"<script.*?</script>", " ", html, flags=re.S | re.I)
    body = re.sub(r"<[^>]+>", " ", body)
    return re.sub(r"\s+", " ", f"{http.get('title', '')} {body}").strip()


INTERNAL_NETS = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "127.0.0.0/8", "fc00::/7", "fe80::/10", "::1/128")


def is_internal_ip(ip: str) -> bool:
    """Private, loopback or link-local address: not reachable from the internet.
    (Documentation ranges such as 203.0.113.0/24, used by the fictional lab, count as public.)"""
    import ipaddress
    try:
        a = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(a in ipaddress.ip_network(n) for n in INTERNAL_NETS if ipaddress.ip_network(n).version == a.version)