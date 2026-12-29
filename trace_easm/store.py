"""SQLite storage for scan snapshots and analyst feedback.

Each scan is stored whole as a JSON snapshot, which makes change detection a
diff between two snapshots. Swap for PostgreSQL (JSONB) when scaling out.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from pathlib import Path

DB = Path(os.environ.get("TRACE_DB", Path(__file__).resolve().parents[1] / "data" / "trace.db"))


def _conn():
    DB.parent.mkdir(parents=True, exist_ok=True)
    c = sqlite3.connect(DB)
    c.row_factory = sqlite3.Row
    c.execute("""CREATE TABLE IF NOT EXISTS scans (id TEXT PRIMARY KEY, created_at TEXT, mode TEXT, label TEXT,
                 summary TEXT, result TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS feedback (id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id TEXT, target TEXT,
                 label TEXT, note TEXT, created_at TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS monitors (label TEXT PRIMARY KEY, every_min REAL, state TEXT,
                 next_at REAL, seen_at REAL)""")
    c.execute("CREATE TABLE IF NOT EXISTS monitor_stop_requests (label TEXT PRIMARY KEY, at REAL)")
    c.execute("CREATE TABLE IF NOT EXISTS investigations (scan_id TEXT PRIMARY KEY, created_at TEXT, result TEXT)")
    return c


def save_scan(result: dict, label: str = "") -> None:
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?)",
                  (result["scan_id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), result["mode"], label,
                   json.dumps(result["summary"]), json.dumps(result)))


def list_scans() -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT id, created_at, mode, label, summary, json_extract(result, '$.seed_domains') AS seeds "
                         "FROM scans ORDER BY created_at, id").fetchall()
    return [{"id": r["id"], "created_at": r["created_at"], "mode": r["mode"], "label": r["label"],
             "summary": json.loads(r["summary"]), "seed_domains": json.loads(r["seeds"] or "[]")} for r in rows]


def monitor_heartbeat(label: str, every_min: float, state: str, next_at: float | None) -> None:
    """Called every few seconds by a running 'monitor' so the dashboard can show it as live."""
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO monitors VALUES (?,?,?,?,?)", (label, every_min, state, next_at, time.time()))


def monitor_stop(label: str) -> None:
    with _conn() as c:
        c.execute("DELETE FROM monitors WHERE label=?", (label,))


def request_monitor_stop(label: str) -> None:
    """Asks a running monitor (started from the dashboard or a terminal) to stop after its current check."""
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO monitor_stop_requests VALUES (?,?)", (label, time.time()))


def take_stop_request(label: str) -> bool:
    with _conn() as c:
        hit = c.execute("SELECT 1 FROM monitor_stop_requests WHERE label=?", (label,)).fetchone()
        if hit:
            c.execute("DELETE FROM monitor_stop_requests WHERE label=?", (label,))
    return bool(hit)


def active_monitors(max_age: float = 90) -> dict:
    """Monitors that reported in the last max_age seconds (a crashed monitor drops off by itself)."""
    with _conn() as c:
        rows = c.execute("SELECT * FROM monitors WHERE seen_at > ?", (time.time() - max_age,)).fetchall()
    return {r["label"]: {"every_min": r["every_min"], "state": r["state"], "next_at": r["next_at"]} for r in rows}


def delete_scans(ids: list[str]) -> list[str]:
    """Delete the given scans (and their feedback). Returns the ids that existed."""
    gone = []
    with _conn() as c:
        for i in ids:
            if c.execute("DELETE FROM scans WHERE id=?", (i,)).rowcount:
                c.execute("DELETE FROM feedback WHERE scan_id=?", (i,))
                c.execute("DELETE FROM investigations WHERE scan_id=?", (i,))
                gone.append(i)
    return gone


def prune_keep_latest(dry_run: bool = False) -> dict:
    """Keep only the newest live scan of each target (same label); lab replays are never touched."""
    keep, remove = {}, []
    for sc in sorted(list_scans(), key=lambda x: (x["created_at"], x["id"])):
        if sc["mode"] != "live":
            continue
        if sc["label"] in keep:
            remove.append(keep[sc["label"]])
        keep[sc["label"]] = sc
    if not dry_run and remove:
        with _conn() as c:
            for sc in remove:
                c.execute("DELETE FROM scans WHERE id=?", (sc["id"],))
                c.execute("DELETE FROM feedback WHERE scan_id=?", (sc["id"],))
    return {"kept": [k["id"] for k in keep.values()], "removed": [r["id"] for r in remove]}


def get_scan(scan_id: str) -> dict | None:
    with _conn() as c:
        if scan_id == "latest":
            r = c.execute("SELECT result FROM scans ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
        else:
            r = c.execute("SELECT result FROM scans WHERE id=?", (scan_id,)).fetchone()
    return json.loads(r["result"]) if r else None


def clear(lab_only: bool = True) -> None:
    """Reset the demo. By default only the lab replays are removed, so live
    scans (and their feedback) survive a demo reset."""
    with _conn() as c:
        if lab_only:
            c.execute("DELETE FROM scans WHERE mode='lab'")
            c.execute("DELETE FROM feedback WHERE scan_id LIKE 'lab_%'")
        else:
            c.execute("DELETE FROM scans")
            c.execute("DELETE FROM feedback")


def next_live_id() -> str:
    """live_1, live_2 ... never reuses an id, even after a reset."""
    with _conn() as c:
        ids = [r["id"] for r in c.execute("SELECT id FROM scans WHERE id LIKE 'live_%'").fetchall()]
    nums = [int(i.split("_")[1]) for i in ids if i.split("_")[1].isdigit()]
    return f"live_{max(nums, default=0) + 1}"


def previous_live(seed_domains: list[str]) -> dict | None:
    """Most recent live scan of the same domain, so change detection compares
    like with like (never a live scan against the lab)."""
    with _conn() as c:
        rows = c.execute("SELECT result FROM scans WHERE mode='live' ORDER BY created_at DESC, id DESC").fetchall()
    for r in rows:
        res = json.loads(r["result"])
        if sorted(res.get("seed_domains") or []) == sorted(seed_domains):
            return res
    return None


def add_feedback(scan_id: str, target: str, label: str, note: str = "") -> dict:
    with _conn() as c:
        cur = c.execute("INSERT INTO feedback (scan_id, target, label, note, created_at) VALUES (?,?,?,?,?)",
                        (scan_id, target, label, note, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
        return {"id": cur.lastrowid, "scan_id": scan_id, "target": target, "label": label, "note": note}


def list_feedback() -> list[dict]:
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM feedback ORDER BY id DESC").fetchall()]


def save_investigation(out: dict) -> None:
    """The agent's verdicts, kept next to the scan (the scan itself is never changed)."""
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO investigations VALUES (?,?,?)", (out["scan_id"], out["ran_at"], json.dumps(out)))


def get_investigation(scan_id: str) -> dict | None:
    with _conn() as c:
        row = c.execute("SELECT result FROM investigations WHERE scan_id=?", (scan_id,)).fetchone()
    return json.loads(row["result"]) if row else None
