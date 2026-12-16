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
    return c


def save_scan(result: dict, label: str = "") -> None:
    with _conn() as c:
        c.execute("INSERT OR REPLACE INTO scans VALUES (?,?,?,?,?,?)",
                  (result["scan_id"], time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), result["mode"], label,
                   json.dumps(result["summary"]), json.dumps(result)))


def list_scans() -> list[dict]:
    with _conn() as c:
        rows = c.execute("SELECT id, created_at, mode, label, summary FROM scans ORDER BY created_at, id").fetchall()
    return [{"id": r["id"], "created_at": r["created_at"], "mode": r["mode"], "label": r["label"],
             "summary": json.loads(r["summary"])} for r in rows]


def get_scan(scan_id: str) -> dict | None:
    with _conn() as c:
        if scan_id == "latest":
            r = c.execute("SELECT result FROM scans ORDER BY created_at DESC, id DESC LIMIT 1").fetchone()
        else:
            r = c.execute("SELECT result FROM scans WHERE id=?", (scan_id,)).fetchone()
    return json.loads(r["result"]) if r else None


def clear() -> None:
    with _conn() as c:
        c.execute("DELETE FROM scans")
        c.execute("DELETE FROM feedback")


def add_feedback(scan_id: str, target: str, label: str, note: str = "") -> dict:
    with _conn() as c:
        cur = c.execute("INSERT INTO feedback (scan_id, target, label, note, created_at) VALUES (?,?,?,?,?)",
                        (scan_id, target, label, note, time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())))
        return {"id": cur.lastrowid, "scan_id": scan_id, "target": target, "label": label, "note": note}


def list_feedback() -> list[dict]:
    with _conn() as c:
        return [dict(r) for r in c.execute("SELECT * FROM feedback ORDER BY id DESC").fetchall()]
