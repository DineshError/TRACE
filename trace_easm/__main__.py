"""Command line: python -m trace_easm <command>

  scan --lab 1|2           replay a recorded Acme Lab scan and store it
  scan --live SCOPE.yaml   run a live scan (only on domains you may test)
  serve [--port 8000]      start the API and dashboard
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from . import store
from .pipeline import run
from .scope import Scope

LAB = Path(__file__).resolve().parents[1] / "lab" / "acme_lab"


def main():
    ap = argparse.ArgumentParser(prog="trace_easm")
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--lab", type=int, choices=[1, 2])
    g.add_argument("--live", metavar="SCOPE_YAML")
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
        res = run(LabSource(LAB / f"scan_{a.lab}.json"), scope, prev=prev, scan_id=f"lab_scan_{a.lab}", mode="lab")
        store.save_scan(res, label=f"Acme Lab replay, scan {a.lab}")
    else:
        scope = Scope.load(a.live)
        from .collectors.live import LiveSource
        res = run(LiveSource(), scope, prev=store.get_scan("latest"), scan_id=f"live_{len(store.list_scans()) + 1}", mode="live")
        store.save_scan(res, label=f"Live scan of {', '.join(scope.seed_domains)}")
    print(json.dumps(res if a.json else res["summary"], indent=2))


if __name__ == "__main__":
    main()
