"""TRACE web API and dashboard.

Run:  uvicorn trace_easm.api:app --port 8000
"""
from __future__ import annotations

import json
import os
import time
from contextlib import asynccontextmanager
from pathlib import Path

import networkx as nx
from fastapi import FastAPI, HTTPException, Request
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
    for key in list(_PROCS):          # monitors started from the dashboard stop with it
        try:
            monitor_stop(key)
        except Exception:  # noqa: BLE001
            pass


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
    if "compliance" not in res:          # scans saved before the mapping existed
        from .engines import compliance
        res["compliance"] = compliance.assess(res)
    return res


_AGENT_LOCK = __import__('threading').Lock()   # one investigation at a time

# ------------------------------------------------------------------ routes
@app.get("/api/health")
def health():
    return {"status": "ok", "scans": len(store.list_scans()), "live_scans_enabled": ALLOW_LIVE}


def _real_bank(seeds, mode="live") -> bool:
    """A scan of a real organisation (not a lab with reserved names). Its findings may be unfixed, so when the
    demo key is set they are shown only to someone who has unlocked the dashboard."""
    from .scope import Scope
    seeds = list(seeds or [])
    fictional = Scope.RESERVED_TLDS + (".example", ".invalid")          # RFC 2606 names used by the labs
    return mode == "live" and bool(seeds) and not all(s.endswith(fictional) for s in seeds)


def _readable(res: dict, request: Request) -> dict:
    if _real_bank(res.get("seed_domains"), res.get("mode", "live")) and not _key_ok(request):
        raise HTTPException(403, "scans of a real organisation are shown only after unlocking with the demo key")
    return res


@app.get("/api/scans")
def scans(request: Request):
    out = store.list_scans()
    if not _key_ok(request):
        out = [sc for sc in out if not _real_bank(sc.get("seed_domains"), sc.get("mode"))]
    live = store.active_monitors()
    newest = {}
    for sc in out:
        if sc["label"] in live:
            newest[sc["label"]] = sc
    for label, sc in newest.items():
        m = live[label]
        sc["monitoring"] = {"every_min": m["every_min"], "state": m["state"],
                            "next_in_s": max(0, round(m["next_at"] - time.time())) if m["next_at"] else None}
    return out


class ScanRequest(BaseModel):
    mode: str = "lab"
    step: int = 2
    scope_file: str | None = None
    domain: str | None = None
    public_test_site: str | None = None
    authorised_by: str | None = None
    approve_hosts: list[str] = []


@app.post("/api/scans")
def new_scan(req: ScanRequest, request: Request):
    _need_key(request)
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
        prev = store.previous_live(scope.seed_domains)
        res = run(LiveSource(known_from=prev), scope, prev=prev, scan_id=store.next_live_id(), mode="live")
        store.save_scan(res, label=f"Live scan of {', '.join(scope.seed_domains)}")
        return res["summary"]
    raise HTTPException(400, "mode must be lab or live")


@app.get("/api/scans/{scan_id}")
def scan(scan_id: str, request: Request):
    return _readable(_scan(scan_id), request)


@app.get("/api/scans/{scan_id}/investigation")
def investigation(scan_id: str, request: Request):
    sid = _readable(_scan(scan_id), request)["scan_id"]
    return store.get_investigation(sid) or {"scan_id": sid, "cases": [], "summary": None}


@app.post("/api/scans/{scan_id}/investigate")
def investigate(scan_id: str, request: Request):
    """Run the Investigation Agent on this scan's uncertain findings (needs the demo key). On a real bank's
    scan it uses DNS only; web checks run only on the own lab, and never an exploit request."""
    _need_key(request)
    from . import agent
    res = _scan(scan_id)
    try:
        tools, _ = agent.tools_for(res)
    except ValueError as e:
        raise HTTPException(400, str(e))
    with _AGENT_LOCK:
        out = agent.investigate(res, tools)
    store.save_investigation(out)
    return out


@app.post("/api/demo/reset")
def reset(request: Request):
    _need_key(request)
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
def feedback(req: Feedback, request: Request):
    _need_key(request)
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


# ---------------------------------------------------------------- one-click demo controls
# Start / stop live monitoring and change the own lab from the dashboard. Only these fixed
# commands can run: the targets come from TRACE_DEMO_DOMAIN and scopes/local-lab.yaml, nothing
# from the request reaches a command line. The monitors keep every rule of the command line
# (5 / 30 min for real targets, back-to-back only for the own lab). TRACE_DEMO_CONTROLS=0 turns
# the controls off.
import signal
import subprocess
import sys
import threading

_PROCS: dict[str, subprocess.Popen] = {}
_BUSY: dict[str, str] = {}
_LOCK = threading.Lock()
LAB_SCOPE = "scopes/local-lab.yaml"
LAB_PORTS = {"www": 18081, "dev": 18085}


def _presets() -> dict:
    bank = [d.strip().lower() for d in os.environ.get("TRACE_DEMO_DOMAIN", "au.bank.in,aubank.in").split(",") if d.strip()]
    lab = Scope.load(ROOT / LAB_SCOPE).seed_domains
    return {
        "bank": {"name": os.environ.get("TRACE_DEMO_NAME", "AU Bank"), "seeds": bank,
                 "plan": "Passive · quick check every 5 min · full scan every 30 min",
                 "args": ["--domain", ",".join(bank), "--every", "5", "--full-every", "30"]},
        "lab": {"name": "Own lab", "seeds": lab, "plan": "Our own Docker servers · back-to-back · alerts in seconds",
                "args": ["--live", LAB_SCOPE, "--every", "0", "--full-every", "5"]},
    }


def _label(p: dict) -> str:
    return f"Live scan of {', '.join(p['seeds'])}"


def _port_open(port: int) -> bool:
    import socket
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.4):
            return True
    except OSError:
        return False


def _key_ok(request: Request | None) -> bool:
    """TRACE_DEMO_KEY (set only in the server's environment, never in Git) locks every button that
    changes something. The presenter opens the dashboard as http://host/#key=<key>; the page then
    sends it in the X-Trace-Key header. Without TRACE_DEMO_KEY set, nothing changes."""
    want = os.environ.get("TRACE_DEMO_KEY", "")
    if not want:
        return True
    import hmac
    got = (request.headers.get("x-trace-key", "") if request is not None else "")
    return hmac.compare_digest(got.encode(), want.encode())


def _need_key(request: Request | None):
    if not _key_ok(request):
        raise HTTPException(403, "this action needs the demo key")


def _controls_on(request: Request | None = None):
    if os.environ.get("TRACE_DEMO_CONTROLS", "1") == "0":
        raise HTTPException(403, "demo controls are turned off (TRACE_DEMO_CONTROLS=0)")
    _need_key(request)


def _lab_script(action: str, timeout: int = 900) -> str:
    r = subprocess.run(["bash", str(ROOT / "scripts" / "local_lab.sh"), action], cwd=ROOT,
                       capture_output=True, text=True, timeout=timeout)
    out = (r.stdout + r.stderr).strip()
    if r.returncode:
        raise RuntimeError(out.splitlines()[-1] if out else f"local_lab.sh {action} failed")
    return out


def _spawn(key: str, p: dict) -> None:
    log = open(store.DB.parent / f"monitor_{key}.log", "a")
    _PROCS[key] = subprocess.Popen([sys.executable, "-m", "trace_easm", "monitor", *p["args"]], cwd=ROOT,
                                   stdout=log, stderr=subprocess.STDOUT, env=os.environ.copy())


def _start_worker(key: str, p: dict) -> None:
    try:
        if key == "lab" and not _port_open(LAB_PORTS["www"]):
            _BUSY[key] = "Starting the lab containers…"
            _lab_script("up")
        _BUSY[key] = "Starting monitoring…"
        _spawn(key, p)
        for _ in range(30):                       # wait until its first heartbeat
            if _label(p) in store.active_monitors():
                break
            time.sleep(0.5)
        _BUSY.pop(key, None)
    except Exception as e:  # noqa: BLE001
        _BUSY[key] = f"error: {e}"


@app.get("/api/monitors")
def monitors(request: Request):
    live = store.active_monitors()
    out = []
    for key, p in _presets().items():
        m = live.get(_label(p))
        busy = _BUSY.get(key)
        row = {"key": key, "name": p["name"], "seeds": p["seeds"], "plan": p["plan"], "label": _label(p),
               "active": bool(m), "busy": busy if busy and not busy.startswith("error") else None,
               "error": busy[7:] if busy and busy.startswith("error") else None,
               "state": m["state"] if m else None, "every_min": m["every_min"] if m else None,
               "next_in_s": max(0, round(m["next_at"] - time.time())) if m and m["next_at"] else None}
        if key == "lab":
            row["lab_running"] = _port_open(LAB_PORTS["www"])
            row["dev_running"] = _port_open(LAB_PORTS["dev"])
        out.append(row)
    from . import notify
    return {"controls": os.environ.get("TRACE_DEMO_CONTROLS", "1") != "0" and _key_ok(request),
            "key_ok": _key_ok(request),
            "locked": os.environ.get("TRACE_DEMO_CONTROLS", "1") != "0" and not _key_ok(request),
            "monitors": out, "alert_channels": notify.channels()}


@app.post("/api/monitors/{key}/start")
def monitor_start(key: str, request: Request):
    _controls_on(request)
    p = _presets().get(key)
    if not p:
        raise HTTPException(404, "unknown monitor")
    with _LOCK:
        if _label(p) in store.active_monitors() or (_BUSY.get(key) and not _BUSY[key].startswith("error")):
            return {"ok": True, "note": "already running"}
        _BUSY[key] = "Starting…"
    threading.Thread(target=_start_worker, args=(key, p), daemon=True).start()
    return {"ok": True}


@app.post("/api/monitors/{key}/stop")
def monitor_stop(key: str, request: Request):
    _controls_on(request)
    p = _presets().get(key)
    if not p:
        raise HTTPException(404, "unknown monitor")
    _BUSY.pop(key, None)
    store.request_monitor_stop(_label(p))       # also reaches a monitor started in a terminal
    proc = _PROCS.pop(key, None)
    if proc and proc.poll() is None:
        proc.send_signal(signal.SIGINT)          # ours: stop now, even mid-scan
        try:
            proc.wait(timeout=15)
        except subprocess.TimeoutExpired:
            proc.kill()
    return {"ok": True}


@app.post("/api/lab/{action}")
def lab_action(action: str, request: Request):
    _controls_on(request)
    if action not in ("add-dev", "remove-dev"):
        raise HTTPException(400, "action must be add-dev or remove-dev")
    try:
        _lab_script(action, timeout=300)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(500, str(e))
    return {"ok": True, "dev_running": _port_open(LAB_PORTS["dev"])}


@app.get("/")
def index():
    return FileResponse(WEB / "index.html")
