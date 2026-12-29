"""Spot-check a random sample of a real scan's assets by hand, to show the results hold outside the labs.

Passive: it only re-runs public DNS lookups (the same kind TRACE makes) and prints the commands a
reviewer can run. It sends nothing to the organisation's web servers.

Run on the server or in Codespaces:
    python scripts/spot_check.py --n 30            # newest live scan, random 30 assets
    python scripts/spot_check.py --n 30 --seed 31  # same sample every time (quote the seed in the report)
Writes spot_check.csv: fill in the "reviewer agrees" column, then count the Y's.
"""
from __future__ import annotations

import argparse
import csv
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from trace_easm import store  # noqa: E402


def dns_now(host: str) -> str:
    try:
        import dns.resolver
        r = dns.resolver.Resolver()
        r.lifetime = 4
        try:
            ans = r.resolve(host, "A")
            return "resolves " + ",".join(a.to_text() for a in ans)
        except dns.resolver.NXDOMAIN:
            return "NXDOMAIN"
        except dns.resolver.NoAnswer:
            try:
                return "CNAME " + r.resolve(host, "CNAME")[0].to_text().rstrip(".")
            except Exception:  # noqa: BLE001
                return "no A record"
    except Exception as e:  # noqa: BLE001
        return f"lookup failed ({type(e).__name__})"


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", default=None, help="scan id (default: newest live full scan)")
    ap.add_argument("--n", type=int, default=30)
    ap.add_argument("--seed", type=int, default=31)
    ap.add_argument("--out", default="spot_check.csv")
    a = ap.parse_args()
    if a.scan:
        res = store.get_scan(a.scan)
    else:
        live = [s for s in store.list_scans() if s["mode"] == "live" and s["summary"].get("scan_kind") == "full"]
        if not live:
            sys.exit("No live full scan found.")
        res = store.get_scan(live[-1]["id"])
    assets = res["assets"]
    random.seed(a.seed)
    sample = random.sample(assets, min(a.n, len(assets)))
    vend = {}
    for v in res.get("third_parties", []):
        for h in v.get("assets", []):
            vend.setdefault(h, []).append(v["name"])
    tk = {t["host"] for t in res.get("takeovers", [])} | {d["host"] for d in res.get("dangling_cnames", [])}
    rows = []
    for x in sorted(sample, key=lambda x: x["host"]):
        h = x["host"]
        rows.append({
            "host": h,
            "TRACE: status": "dangling CNAME (kept as a risk, flagged for takeover check)" if h in tk else "listed as live asset",
            "TRACE: ownership confidence": x.get("confidence"),
            "TRACE: environment": x.get("environment"),
            "TRACE: shadow (not in inventory)": "yes" if x.get("shadow") else "no",
            "TRACE: vendors": ", ".join(vend.get(h, [])),
            "DNS now": dns_now(h),
            "check commands": f"dig +short A {h} ; dig +short CNAME {h} ; curl -s 'https://crt.sh/?q={h}&output=json' | head -c 300",
            "reviewer agrees (Y/N)": "",
            "reviewer note": "",
        })
    with open(a.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    still = sum(1 for r in rows if r["DNS now"].startswith(("resolves", "CNAME")))
    print(f"Scan {res['scan_id']} ({res['observed_at']}): sampled {len(rows)} of {len(assets)} assets with seed {a.seed}.")
    dang = sum(1 for r in rows if r["TRACE: status"].startswith("dangling"))
    print(f"DNS right now: {still} of {len(rows)} resolve; {dang} of {len(rows)} TRACE already flagged as dangling CNAMEs.")
    if res.get("seed_domains") and len([a for a in assets if not a.get("shadow")]) <= len(res["seed_domains"]) + 2:
        print("Note: the scope file lists almost no known inventory, so nearly every host counts as 'shadow'. "
              "Shadow status is only meaningful with the bank's real asset inventory.")
    print(f"Wrote {a.out}: review each row and fill in 'reviewer agrees (Y/N)'.")


if __name__ == "__main__":
    main()
