"""API inventory: REST, SOAP and GraphQL endpoints from JavaScript bundles,
archived URLs and exposed specifications. Endpoints that are used or archived
but not described in any specification are shadow APIs."""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from ..models import ev
from ..util import host_of

URL_RE = re.compile(r"https?://[a-z0-9.-]+(?:/[A-Za-z0-9_\-./]*)?(?:\?[^\"'\s)]*)?", re.I)
API_HINT = re.compile(r"/v\d+/|/api/|graphql|/soap/|wsdl|\.json$", re.I)


def _kind(url: str) -> str:
    u = url.lower()
    if "graphql" in u:
        return "GraphQL"
    if "/soap/" in u or "wsdl" in u:
        return "SOAP"
    return "REST"


def _norm(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.hostname}{p.path.rstrip('/')}"


def inventory(obs: dict, owned: set[str], env: dict[str, str]) -> list[dict]:
    at = obs["observed_at"]
    apis: dict[str, dict] = {}

    def add(url, source, raw, documented=False, auth=None, version=None):
        h = host_of(url)
        if h not in owned:
            return
        key = _norm(url)
        a = apis.setdefault(key, {"endpoint": key, "host": h, "type": _kind(url), "version": None, "auth": None,
                                  "documented": False, "sources": [], "evidence": []})
        a["documented"] = a["documented"] or documented
        if auth and not a["auth"]:
            a["auth"] = auth
        v = version or (re.search(r"/v(\d+)/", key + "/") or [None, None])[1]
        if v and not a["version"]:
            a["version"] = v if not str(v).isdigit() else f"v{v}"
        if source not in a["sources"]:
            a["sources"].append(source)
        a["evidence"].append(ev(source, raw, at).to_dict())

    for url, body in obs.get("js", {}).items():
        for m in URL_RE.findall(body):
            if API_HINT.search(m) or host_of(m).split(".")[0].endswith("api"):
                auth = "API key in query string" if "api_key=" in m else None
                add(m, "javascript_bundle", f"{url} references {m}", auth=auth)
    for u in obs.get("archive", []):
        if API_HINT.search(u) or host_of(u).split(".")[0].endswith("api"):
            add(u, "archived_url", u)
    for host, probes in (obs.get("probes") or {}).items():
        for path, res in probes.items():
            body = res.get("body", "")
            if path.endswith((".json", "api-docs")) and ('"openapi"' in body or '"swagger"' in body):
                try:
                    spec = json.loads(body)
                except ValueError:
                    continue
                ver = spec.get("info", {}).get("version")
                for p, ops in spec.get("paths", {}).items():
                    sec = any(op.get("security") for op in ops.values() if isinstance(op, dict))
                    add(f"https://{host}{p}", "openapi_spec", f"{path} declares {p}", documented=True,
                        auth="OAuth 2.0" if sec else "None declared in spec", version=ver)
            elif "wsdl" in path.lower() and "<definitions" in body:
                ver = (re.search(r'version="([^"]+)"', body) or [None, None])[1]
                auth = "Basic" if "http:basic" in body else None
                add(f"https://{host}{path.split('?')[0]}", "wsdl", f"{path}: {body[:80]}", documented=True, auth=auth, version=ver)
            elif "graphql" in path and "__schema" in body:
                add(f"https://{host}{path}", "authorised_probe", f"Introspection query on {path} answered without credentials",
                    auth="None (introspection open)")
    out = []
    for a in apis.values():
        a["shadow"] = not a["documented"]
        e = env.get(a["host"], "Production")
        a["exposure"] = f"Public, {e}"
        no_auth = a["auth"] and a["auth"].startswith("None")
        weak = a["auth"] in ("API key in query string", "Basic")
        if (a["shadow"] and (no_auth or e != "Production")) or (no_auth and e != "Production"):
            a["risk"] = "High"
        elif a["shadow"] or weak or e != "Production":
            a["risk"] = "Medium"
        else:
            a["risk"] = "Low"
        a["auth"] = a["auth"] or "Not observed"
        a["version"] = a["version"] or "Not versioned"
        out.append(a)
    return sorted(out, key=lambda a: ({"High": 0, "Medium": 1, "Low": 2}[a["risk"]], a["endpoint"]))
