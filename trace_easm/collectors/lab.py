"""Replay a recorded scan of the Acme Lab dataset through the scope guard."""
from __future__ import annotations

import json
from pathlib import Path

from ..scope import Scope


class LabSource:
    def __init__(self, scan_file: str | Path):
        self.path = Path(scan_file)
        self.raw = json.loads(self.path.read_text())

    def collect(self, scope: Scope) -> dict:
        obs = json.loads(json.dumps(self.raw))  # deep copy
        # A real scan only learns about hosts it has seen in certificate logs
        # (or predicts later); the recorded DNS and HTTP data for other hosts
        # stays hidden until the predictor finds them.
        seen = {s for c in obs["ct"] for s in c["sans"]} | set(scope.seed_domains)
        seen |= {"www." + s for s in seen}
        for section in ("dns", "http"):
            obs[section] = {k: v for k, v in obs[section].items() if k in seen or k.count(".") == 1}
        apex_txt = []
        for apex in scope.seed_domains:
            apex_txt += obs["dns"].get(apex, {}).get("TXT", [])
        scope.verify_ownership(apex_txt)
        # Same HTTP rule as live scans: pages are only "fetched" for hosts the
        # scope guard allows (the fictional lab opts in to recorded out-of-scope pages).
        obs["http"] = {h: v for h, v in obs["http"].items() if scope.allow_http("replay_home_page", h)}
        # Active data is only kept for hosts the scope guard allows.
        for section in ("probes", "ports", "banners"):
            kept = {}
            for host, val in obs.get(section, {}).items():
                if scope.allow_active(f"replay_{section}", host):
                    kept[host] = val
            obs[section] = kept
        return obs

    def fetch(self, host: str, scope: Scope) -> dict:
        """Data a live scan would gather for a newly found host."""
        out = {"dns": self.raw["dns"].get(host),
               "http": self.raw["http"].get(host) if scope.allow_http("replay_home_page", host) else None}
        for section in ("probes", "ports", "banners"):
            if host in self.raw.get(section, {}) and scope.allow_active(f"replay_{section}", host):
                out[section] = self.raw[section][host]
        return out

    def intel(self, scope: Scope, assets: list[dict], lookalikes: list[dict]) -> tuple[list[dict], list[dict]]:
        """Recorded threat-intel mentions (lawful sources only) and which sources ran."""
        f = self.path.parent / "intel_feed.json"
        if not f.exists():
            return [], [{"source": "Recorded lab feed", "status": "missing"}]
        ms = json.loads(f.read_text())["mentions"]
        names = sorted({m["source"] for m in ms})
        return ms, [{"source": n, "status": "replayed"} for n in names] + \
            [{"source": "TRACE certificate-transparency scan", "status": "ran"}]

    def resolver(self):
        dns = self.raw["dns"]

        def resolve(host: str):
            rec = dns.get(host)
            return rec if rec and rec.get("status") == "NOERROR" else None
        return resolve