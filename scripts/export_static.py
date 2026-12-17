"""Export a static copy of the dashboard (no backend) to site/.

The static site shows saved output from the real pipeline for both lab
scans and the benchmark. Host it on GitHub Pages, Netlify or any static
host as the live demo link. Interactive simulations run in the browser on
that saved data; feedback and new scans need the API.

Run:  python scripts/export_static.py
"""
import json
import html
import os
import shutil
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from trace_easm.collectors.lab import LabSource
from trace_easm.pipeline import run
from trace_easm.scope import Scope

ROOT = Path(__file__).resolve().parents[1]
LAB = ROOT / "lab" / "acme_lab"
SITE = ROOT / "site"


def main():
    if SITE.exists():
        shutil.rmtree(SITE)
    (SITE / "snapshot").mkdir(parents=True)
    # The static site has no API: tell the page so it reads the snapshot directly
    # instead of trying /api first (which would log a 404 in the browser console).
    page = (ROOT / "trace_easm" / "web" / "index.html").read_text(encoding="utf-8")
    page = page.replace("<head>", '<head>\n<meta name="trace-static" content="1">', 1)
    # Optional: a link to the recorded demo video, shown in the Live monitoring panel of the static site.
    video = os.environ.get("TRACE_DEMO_VIDEO", "").strip()
    if video.startswith("https://"):
        page = page.replace("<head>", '<head>\n<meta name="trace-demo-video" content="' + html.escape(video, quote=True) + '">', 1)
    (SITE / "index.html").write_text(page, encoding="utf-8")
    r1 = run(LabSource(LAB / "scan_1.json"), Scope.load(LAB / "scope.yaml"), scan_id="lab_scan_1")
    r2 = run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"), prev=r1, scan_id="lab_scan_2")
    scans = []
    for i, r in enumerate((r1, r2), 1):
        (SITE / "snapshot" / f"{r['scan_id']}.json").write_text(json.dumps(r))
        scans.append({"id": r["scan_id"], "created_at": r["observed_at"], "mode": "lab",
                      "label": f"Acme Lab replay, scan {i}", "summary": r["summary"]})
    (SITE / "snapshot" / "scans.json").write_text(json.dumps(scans))
    shutil.copy(ROOT / "benchmark" / "results.json", SITE / "snapshot" / "benchmark.json")
    (SITE / ".nojekyll").write_text("")
    print("Static site written to", SITE)


if __name__ == "__main__":
    main()