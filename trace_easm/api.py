"""TRACE web API and dashboard.

Run:  uvicorn trace_easm.api:app --port 8000
"""
from __future__ import annotations

import json
import os
from contextlib import asynccontextmanager
from pathlib import Path

import networkx as nx
from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse
from pydantic import BaseModel

from . import store
from .collectors.lab import LabSource
from .engines import risk
from .pipeline import ENGINE_VERSION, run
from .scope import Scope

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab" / "acme_lab"
WEB = Path(__file__).resolve().parent / "web"
ALLOW_LIVE = os.environ.get("TRACE_ALLOW_LIVE") == "1"



def lab_scan(step: int) -> dict:
    scope = Scope.load(LAB / "scope.yaml")
    prev = store.get_scan(f"lab_scan_{step - 1}") if step > 1 else None
    if prev and prev.get("engine_version") != ENGINE_VERSION:   # stored by an older TRACE: refresh it
        prev = lab_scan(step - 1)
    res = run(LabSource(LAB / f"scan_{step}.json"), scope, prev=prev, scan_id=f"lab_scan_{step}", mode="lab")
    store.save_scan(res, label=f"Acme Lab replay, scan {step}")
    return res


@asynccontextmanager
async def lifespan(_app):
    # The Acme Lab demo is always available, even when live scans already exist.
    first = store.get_scan("lab_scan_1")
    if not first or first.get("engine_version") != ENGINE_VERSION:
        lab_scan(1)
    yield


app = FastAPI(title="TRACE", version="0.1.0", lifespan=lifespan,
              description="Third-party Risk & Attack-surface Correlation Engine")


def _graph(res: dict) -> nx.MultiDiGraph:
    G = nx.MultiDiGraph()
    for n in res["attack_graph"]["nodes"]:
        G.add_node(n["id"], **{k: v for k, v in n.items() if k != "id"})
    for e in res["attack_graph"]["edges"]:
        G.add_edge(e["src"], e["dst"], key=e["key"], **{k: v for k, v in e.items() if k not in ("src", "dst", "key")})
    return G


def _scan(scan_id: str) -> dict:
    res = store.get_scan(scan_id)
    if not res:
        raise HTTPException(404, f"No scan {scan_id}")
    return res


# ------------------------------------------------------------------ routes
@app.get("/api/health")
def health():
    return {"status": "ok", "scans": len(store.list_scans()), "live_scans_enabled": ALLOW_LIVE}


@app.get("/api/scans")
def scans():
    return store.list_scans()


class ScanRequest(BaseModel):
    mode: str = "lab"
    step: int = 2
    scope_file: str | None = None
    domain: str | None = None
    public_test_site: str | None = None
    authorised_by: str | None = None
    approve_hosts: list[str] = []


@app.post("/api/scans")
def new_scan(req: ScanRequest):
    if req.mode == "lab":
        if req.step not in (1, 2):
            raise HTTPException(400, "The lab has recorded scans 1 and 2")
        if req.step == 2 and not store.get_scan("lab_scan_1"):
            lab_scan(1)
        return lab_scan(req.step)["summary"]
    if req.mode == "live":
        if not ALLOW_LIVE:
            raise HTTPException(403, "Live scans are disabled on this server. Run TRACE locally with TRACE_ALLOW_LIVE=1 and your own scope file.")
        from .collectors.live import LiveSource
        if req.domain:
            try:
                scope = Scope.quick(req.domain, req.public_test_site, req.authorised_by, req.approve_hosts)
            except ValueError as e:
                raise HTTPException(400, str(e))
        else:
            f = Path(req.scope_file or (ROOT / "scope.yaml")).resolve()
            if f.suffix not in (".yaml", ".yml") or not (f.parent == ROOT or (ROOT / "scopes") in f.parents):
                raise HTTPException(400, "scope_file must be a .yaml file in the repository root or scopes/")
            scope = Scope.load(f)
        res = run(LiveSource(), scope, prev=store.previous_live(scope.seed_domains), scan_id=store.next_live_id(), mode="live")
        store.save_scan(res, label=f"Live scan of {', '.join(scope.seed_domains)}")
        return res["summary"]
    raise HTTPException(400, "mode must be lab or live")


@app.get("/api/scans/{scan_id}")
def scan(scan_id: str):
    return _scan(scan_id)


@app.post("/api/demo/reset")
def reset():
    store.clear()
    return lab_scan(1)["summary"]


class Compromise(BaseModel):
    scan_id: str = "latest"
    vendor: str


@app.post("/api/simulate/compromise")
def compromise(req: Compromise):
    res = _scan(req.scan_id)
    return risk.blast_radius(_graph(res), req.vendor)


class FixSet(BaseModel):
    scan_id: str = "latest"
    fixes: list[str] = []


@app.post("/api/remediation/evaluate")
def evaluate(req: FixSet):
    res = _scan(req.scan_id)
    G = _graph(res)
    removed = set()
    for f in res["fixes"]:
        if f["id"] in req.fixes:
            removed |= {tuple(e) for e in f["edges"]}
    allp = risk.paths(G, limit=0)
    live = risk.paths(G, removed=removed, limit=0)
    before, after = risk.jewel_risk(allp), risk.jewel_risk(live)
    cut = len(allp) - len(live)
    return {"paths_before": len(allp), "paths_after": len(live), "paths_cut": cut,
            "risk_before": round(sum(before.values()), 4), "risk_after": round(sum(after.values()), 4),
            "effort": sum(f["effort"] for f in res["fixes"] if f["id"] in req.fixes),
            "remaining": [{"edges": p["edges"], "p": round(p["p"], 4)} for p in live[:15]]}


class Feedback(BaseModel):
    scan_id: str = "latest"
    target: str
    label: str
    note: str = ""


@app.post("/api/feedback")
def feedback(req: Feedback):
    if req.label not in ("confirm", "reject"):
        raise HTTPException(400, "label must be confirm or reject")
    return store.add_feedback(req.scan_id, req.target, req.label, req.note)


@app.get("/api/feedback")
def feedback_list():
    return store.list_feedback()


@app.get("/api/benchmark")
def benchmark():
    p = ROOT / "benchmark" / "results.json"
    if not p.exists():
        raise HTTPException(404, "Run python -m benchmark.run first")
    return json.loads(p.read_text())


@app.get("/")
def index():
    return FileResponse(WEB / "index.html")