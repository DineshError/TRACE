"""Scope guard: TRACE refuses to touch anything outside the authorised scope.

Passive sources (certificate transparency, public DNS) may be queried for the
seed keywords. Active checks (HTTP requests, port checks, probes) are allowed
only on hosts under an allowed apex, and only after the ownership TXT record
has been verified. Every decision is written to the audit log.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from pathlib import Path

import yaml


class OutOfScope(Exception):
    pass


@dataclass
class Scope:
    organisation: str
    seed_domains: list[str]
    keywords: list[str]
    inventory: list[str]
    allow_apexes: list[str]
    active_enabled: bool
    proof_record: str | None
    crown_jewels: list[dict]
    business_tags: dict[str, str]
    authorisation: dict | None = None
    public_fetch_outside_scope: bool = False
    approved_hosts: list = field(default_factory=list)   # [{"host", "reason"}], exact host names only
    local_lab: dict = field(default_factory=dict)        # {"www.trace-lab.internal": "127.0.0.1:18081"}
    ownership_verified: bool = False
    audit: list[dict] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path) -> "Scope":
        d = yaml.safe_load(Path(path).read_text())
        ac = d.get("active_checks", {}) or {}
        return cls(
            organisation=d["organisation"],
            seed_domains=[s.lower() for s in d["seed_domains"]],
            keywords=[k.lower() for k in d.get("keywords", [])],
            inventory=[h.lower() for h in d.get("inventory", [])],
            allow_apexes=[a.lower() for a in ac.get("allow_apexes", d["seed_domains"])],
            active_enabled=bool(ac.get("enabled", False)),
            proof_record=(d.get("ownership_proof") or {}).get("record"),
            crown_jewels=d.get("crown_jewels", []),
            business_tags={k.lower(): v for k, v in (d.get("business_tags") or {}).items()},
            authorisation=d.get("authorisation"),
            public_fetch_outside_scope=bool(d.get("public_fetch_outside_scope", False)),
            approved_hosts=cls.validate_approved(d.get("approved_third_party_hosts") or []),
            local_lab=cls.validate_local_lab(d.get("local_lab") or {}, [x.lower() for x in d["seed_domains"]]),
        )

    @classmethod
    def quick(cls, target: str, public_test_site: str | None = None, authorised_by: str | None = None,
              approve_hosts: list[str] | None = None) -> "Scope":
        """Build a scope from a single domain, so a new target needs no YAML.

        Without an authorisation reference the scan is passive only (certificate
        transparency and public DNS). Active checks need --public-test-site URL
        or --authorised-by REFERENCE (or a TXT proof in a full scope file)."""
        from .util import apex_of
        clean = [t.lower().strip().removeprefix("https://").removeprefix("http://").split("/")[0].split(":")[0].rstrip(".")
                 for t in target.split(",") if t.strip()]
        apexes = list(dict.fromkeys(apex_of(h) for h in clean))
        hosts = list(dict.fromkeys([h for h in clean] + [x for a in apexes for x in (a, "www." + a)]))
        auth = None
        if public_test_site:
            auth = {"type": "public_test_site", "reference": public_test_site}
        elif authorised_by:
            auth = {"type": "written_permission", "reference": authorised_by}
        # Brand keyword for the certificate search: au.bank.in -> "aubank" (the
        # label plus the sector word), acme-lab.example -> "acme-lab". Keywords
        # shorter than 4 letters ("au") would match half the internet, so they
        # are dropped; the exact-domain searches still run.
        from .util import TWO_LEVEL
        kws = []
        for a in apexes:
            parts = a.split(".")
            suffix = ".".join(parts[-2:]) if ".".join(parts[-2:]) in TWO_LEVEL else parts[-1]
            label = a[: -len(suffix) - 1]
            sector = suffix.split(".")[0] if suffix in ("bank.in", "fin.in") else ""
            kw = (label + sector) if len(label) < 4 and sector else label
            if len(kw.replace("-", "")) >= 4:
                kws.append(kw)
        kws = list(dict.fromkeys(kws))
        bank_hosts = list(hosts)
        approved = []
        if approve_hosts:
            if not auth:
                raise ValueError("Approving third-party hosts needs --authorised-by (the written approval that names them)")
            approved = cls.validate_approved([{"host": h, "reason": auth["reference"]} for h in approve_hosts])
            hosts = list(dict.fromkeys(hosts + [a["host"] for a in approved]))
        return cls(
            organisation=", ".join(apexes), seed_domains=apexes, keywords=kws,
            inventory=hosts, allow_apexes=apexes, active_enabled=auth is not None, proof_record=None,
            crown_jewels=[{"id": "main_data", "name": f"{apexes[0]} application data", "serves_via": bank_hosts, "leak_markers": []}],
            business_tags={}, authorisation=auth, approved_hosts=approved,
        )

    RESERVED_TLDS = (".internal", ".test", ".localhost")

    @classmethod
    def validate_local_lab(cls, mapping: dict, seeds: list[str]) -> dict:
        """A team's own containers, reachable only on this machine or a private
        network. Names must sit under a reserved, never-public domain (.internal,
        .test, .localhost) and point at a loopback or private address with a port,
        so a local lab can never send a request to a real internet host."""
        import ipaddress
        out = {}
        if not mapping:
            return out
        for seed in seeds:
            if not seed.endswith(cls.RESERVED_TLDS):
                raise ValueError(f"local_lab needs reserved seed domains (.internal, .test, .localhost), not {seed}")
        for host, target in mapping.items():
            host = str(host).lower().rstrip(".")
            if not host.endswith(cls.RESERVED_TLDS) or not any(host == s or host.endswith("." + s) for s in seeds):
                raise ValueError(f"local_lab host {host} must be under the reserved seed domains")
            ip, _, port = str(target).rpartition(":")
            try:
                addr = ipaddress.ip_address(ip)
            except ValueError:
                raise ValueError(f"local_lab target for {host} must be IP:port, got {target}") from None
            if not (addr.is_loopback or addr.is_private) or not port.isdigit() or not 1 <= int(port) <= 65535:
                raise ValueError(f"local_lab target for {host} must be a loopback or private IP with a port, got {target}")
            out[host] = f"{ip}:{port}"
        return out

    @staticmethod
    def validate_approved(items: list) -> list[dict]:
        """Bank-branded SaaS hosts (e.g. aubank.vendor.com) the bank has approved
        one by one. Exact host names only: no wildcards and never a whole vendor
        domain, which would cover every other customer of that vendor."""
        from .util import apex_of
        out = []
        for it in items:
            host = (it.get("host") if isinstance(it, dict) else str(it)).lower().strip().rstrip(".")
            reason = (it.get("reason") if isinstance(it, dict) else "") or ""
            if "*" in host or "/" in host or ":" in host:
                raise ValueError(f"approved host must be an exact host name, not a pattern: {host}")
            if host == apex_of(host):
                raise ValueError(f"approved host {host} is a whole domain; approve the bank's own host on it, e.g. aubank.{host}")
            if not reason.strip():
                raise ValueError(f"approved host {host} needs a reason (the approval reference)")
            out.append({"host": host, "reason": reason.strip()})
        return out

    def in_scope(self, host: str) -> bool:
        """Inside the authorised apex domains, or one exactly approved third-party host."""
        host = host.lower().rstrip(".")
        return self.in_apex(host) or any(host == a["host"] for a in self.approved_hosts)

    def to_yaml(self) -> str:
        d = {"organisation": self.organisation, "seed_domains": self.seed_domains, "keywords": self.keywords,
             "inventory": self.inventory, "active_checks": {"enabled": self.active_enabled, "allow_apexes": self.allow_apexes},
             "crown_jewels": self.crown_jewels, "business_tags": self.business_tags}
        if self.authorisation:
            d["authorisation"] = self.authorisation
        if self.approved_hosts:
            d["approved_third_party_hosts"] = self.approved_hosts
        return yaml.safe_dump(d, sort_keys=False)

    # ------------------------------------------------------------------
    def _log(self, action: str, target: str, allowed: bool, reason: str) -> None:
        self.audit.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "action": action,
                           "target": target, "allowed": allowed, "reason": reason})

    def verify_ownership(self, txt_records: list[str]) -> bool:
        """Active checks need either the TXT proof on a seed domain, or a written
        authorisation recorded in the scope file (for example a public test site
        whose owner invites scanning). Both are logged."""
        ok = self.proof_record is not None and any(self.proof_record in t for t in txt_records)
        reason = "TXT proof found"
        auth = self.authorisation or {}
        own_lab_ok = auth.get("type") != "own_lab" or all(s.endswith(self.RESERVED_TLDS) for s in self.seed_domains)
        if not own_lab_ok:
            reason = "own_lab authorisation is only valid for reserved lab domains (.internal, .test, .localhost)"
        if not ok and own_lab_ok and auth.get("type") in ("public_test_site", "written_permission", "own_lab") and auth.get("reference"):
            ok = True
            reason = f"Authorised by {auth['type'].replace('_', ' ')}: {auth['reference']}"
        elif not ok and own_lab_ok:
            reason = "TXT proof missing: active checks stay off"
        self.ownership_verified = ok
        self._log("verify_ownership", ",".join(self.seed_domains), ok, reason)
        return ok

    def in_apex(self, host: str) -> bool:
        host = host.lower().rstrip(".")
        return any(host == a or host.endswith("." + a) for a in self.allow_apexes)

    def check_active(self, action: str, host: str) -> None:
        """Raise OutOfScope unless an active check on this host is allowed."""
        if not self.active_enabled:
            self._log(action, host, False, "active checks disabled in scope file")
            raise OutOfScope(f"active checks are disabled: {host}")
        if not self.ownership_verified:
            self._log(action, host, False, "ownership not verified")
            raise OutOfScope(f"ownership not verified: {host}")
        if not self.in_scope(host):
            self._log(action, host, False, "host outside allowed apex domains and approved hosts")
            raise OutOfScope(f"outside scope: {host}")
        self._log(action, host, True, "in scope")

    def allow_http(self, action: str, host: str) -> bool:
        """Any HTTP request at all (even one home-page GET) needs verified
        authorisation, and the host must be inside the authorised apex domains.
        Without authorisation TRACE stays fully passive: certificate logs and DNS.
        public_fetch_outside_scope exists only for the fictional lab replay."""
        if not self.ownership_verified:
            self._log(action, host, False, "no authorisation: passive only (CT and DNS)")
            return False
        if not (self.in_scope(host) or self.public_fetch_outside_scope):
            self._log(action, host, False, "host outside authorised domains: never contacted")
            return False
        appr = next((a for a in self.approved_hosts if a["host"] == host.lower()), None)
        self._log(action, host, True, f"approved third-party host ({appr['reason']})" if appr else "authorised, in scope")
        return True

    def allow_active(self, action: str, host: str) -> bool:
        try:
            self.check_active(action, host)
            return True
        except OutOfScope:
            return False
