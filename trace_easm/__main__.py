"""Command line: python -m trace_easm <command>

  scan --lab 1|2           replay a recorded Acme Lab scan and store it
  scan --live SCOPE.yaml   run a live scan (only on domains you may test)
  scan --domain DOMAIN     quick live scan of one domain, no scope file needed
       [--public-test-site URL | --authorised-by REFERENCE]   turn on active checks
  serve [--port 8000]      start the API and dashboard
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import store
from .pipeline import ENGINE_VERSION, run
from .scope import Scope

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


def main():
    ap = argparse.ArgumentParser(prog="trace_easm")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--lab", type=int, choices=[1, 2])
    g.add_argument("--live", metavar="SCOPE_YAML")
    g.add_argument("--domain", metavar="DOMAIN", help="e.g. testphp.vulnweb.com, or several: au.bank.in,aubank.in")
    au = s.add_mutually_exclusive_group()
    au.add_argument("--public-test-site", metavar="URL", help="page where the owner invites scanning")
    au.add_argument("--authorised-by", metavar="REFERENCE", help="your written permission, e.g. an email or ticket id")
    s.add_argument("--approve-host", action="append", metavar="HOST", default=[],
                   help="a bank-branded SaaS host approved in writing (exact name, repeatable); needs --authorised-by")
    s.add_argument("--json", action="store_true", help="print the full result")
    v = sub.add_parser("serve")
    v.add_argument("--port", type=int, default=8000)
    v.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    if a.cmd == "serve":
        import uvicorn
        uvicorn.run("trace_easm.api:app", host=a.host, port=a.port)
        return
    if a.lab:
        scope = Scope.load(LAB / "scope.yaml")
        from .collectors.lab import LabSource
        prev = store.get_scan(f"lab_scan_{a.lab - 1}") if a.lab > 1 else None
        if prev and prev.get("engine_version") != ENGINE_VERSION:   # stored by an older TRACE: refresh it
            prev = run(LabSource(LAB / f"scan_{a.lab - 1}.json"), Scope.load(LAB / "scope.yaml"),
                       scan_id=f"lab_scan_{a.lab - 1}", mode="lab")
            store.save_scan(prev, label=f"Acme Lab replay, scan {a.lab - 1}")
        res = run(LabSource(LAB / f"scan_{a.lab}.json"), scope, prev=prev, scan_id=f"lab_scan_{a.lab}", mode="lab")
        store.save_scan(res, label=f"Acme Lab replay, scan {a.lab}")
    else:
        if a.domain:
            try:
                scope = Scope.quick(a.domain, a.public_test_site, a.authorised_by, a.approve_host)
            except ValueError as e:
                raise SystemExit(f"error: {e}")
            out = Path("scopes") / f"{scope.seed_domains[0]}.yaml"
            out.parent.mkdir(exist_ok=True)
            out.write_text(scope.to_yaml())
            mode = "active checks ON" if scope.active_enabled else "passive only (no authorisation given)"
            print(f"Scope saved to {out} ({mode}). Edit it to add inventory or crown jewels, then use --live {out}")
        else:
            scope = Scope.load(a.live)
        from .collectors.live import LiveSource
        res = run(LiveSource(), scope, prev=store.previous_live(scope.seed_domains), scan_id=store.next_live_id(), mode="live")
        store.save_scan(res, label=f"Live scan of {', '.join(scope.seed_domains)}")
    print(json.dumps(res if a.json else res["summary"], indent=2))


if __name__ == "__main__":
    main()