"""Command line: python -m trace_easm <command>

  scan --lab 1|2           replay a recorded Acme Lab scan and store it
  scan --live SCOPE.yaml   run a live scan (only on domains you may test)
  scan --domain DOMAIN     quick live scan of one domain, no scope file needed
       [--public-test-site URL | --authorised-by REFERENCE]   turn on active checks
  monitor --domain D | --live SCOPE [--every MIN] [--full-every MIN]
                           quick re-checks on a schedule, full discovery less often; prints alerts
  scan ... --quick         re-check only the previous scan's live assets (seconds)
  scans [--keep-latest]    list saved scans, or delete older live scans of each target
  scans --delete ID ...    delete specific scans (ids from "scans")
  serve [--port 8000]      start the API and dashboard
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from . import notify, store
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
    s.add_argument("--quick", action="store_true", help="re-check only the previous scan's live assets (seconds, not minutes)")
    s.add_argument("--json", action="store_true", help="print the full result")
    m = sub.add_parser("monitor", help="re-scan on a schedule and alert on important changes")
    mg = m.add_mutually_exclusive_group(required=True)
    mg.add_argument("--live", metavar="SCOPE_YAML")
    mg.add_argument("--domain", metavar="DOMAIN")
    m.add_argument("--every", type=float, default=5,
                   help="minutes between quick re-checks (real targets: at least 5; own lab: 0 = back-to-back)")
    m.add_argument("--full-every", type=float, default=30,
                   help="minutes between full discovery scans (real targets: at least 30; own lab: at least 1)")
    m.add_argument("--authorised-by", metavar="REFERENCE")
    m.add_argument("--public-test-site", metavar="URL")
    m.add_argument("--rounds", type=int, default=0, help="stop after this many scans (0 = until Ctrl+C)")
    k = sub.add_parser("scans", help="list saved scans, or clean up old ones")
    k.add_argument("--keep-latest", action="store_true", help="delete older live scans of each target (lab replays are kept)")
    k.add_argument("--delete", nargs="+", metavar="SCAN_ID", help="delete these scans, e.g. live_1 live_2")
    g = sub.add_parser("investigate", help="run the Investigation Agent on a saved scan's uncertain findings")
    g.add_argument("scan_id", nargs="?", default="latest")
    sub.add_parser("notify-test", help="send a test alert to the configured Slack / Teams / email / webhook channels")
    v = sub.add_parser("serve")
    v.add_argument("--port", type=int, default=8000)
    v.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    if a.cmd == "monitor":
        return monitor(a)
    if a.cmd == "investigate":
        from . import agent
        res = store.get_scan(a.scan_id)
        if not res:
            print(f"No scan {a.scan_id}")
            return 1
        tools, _ = agent.tools_for(res)
        out = agent.investigate(res, tools)
        store.save_investigation(out)
        for c in out["cases"]:
            print(f"[{c['verdict']}] {c['kind']}: {c['target']}\n    {c['summary']}")
            for st in c["steps"]:
                print(f"      {st['n']}. {st['action']} -> {st['result']}" + (f"   ({st['command']})" if st.get("command") else ""))
        sm = out["summary"]
        print(f"\n{sm['cases']} findings investigated in {sm['seconds']} s: {sm['confirmed']} confirmed, {sm['fixed']} fixed, "
              f"{sm['raised']} raised, {sm['downgraded']} downgraded, {sm['needs_human']} need a human. "
              f"{sm['dns_queries']} DNS lookups, {sm['web_requests']} web requests, 0 exploit requests "
              f"({out['tools']}).")
        return 0
    if a.cmd == "notify-test":
        ch = notify.channels()
        if not ch:
            print("No alert channel configured. Set TRACE_SLACK_WEBHOOK, TRACE_TEAMS_WEBHOOK, TRACE_ALERT_WEBHOOK "
                  "or TRACE_SMTP_HOST + TRACE_ALERT_EMAIL_TO (see README, Alerts).")
            return 1
        out = notify.send([{"severity": "high", "detail": "Test: new shadow asset dev.example.internal (this is a test, nothing was found)"}],
                          "test", "test", test=True)
        print("sent to: " + (", ".join(out["sent"]) or "none"))
        for f in out["failed"]:
            print("failed: " + f)
        return 0 if out["sent"] and not out["failed"] else 1
    if a.cmd == "scans":
        if a.delete:
            gone = store.delete_scans(a.delete)
            print(f"Deleted: {', '.join(gone) or 'nothing (no such scan id)'}")
        if a.keep_latest:
            res = store.prune_keep_latest()
            print(f"Removed {len(res['removed'])} older live scans; kept the newest of each target.")
        for sc in store.list_scans():
            print(f"{sc['id']:<12} {sc['created_at']}  {sc['mode']:<4}  {sc['label']}")
        return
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
        prev = store.previous_live(scope.seed_domains)
        if a.quick and not prev:
            print("[trace] no earlier scan of this target: running a full scan first")
        res = run(LiveSource(quick_from=prev if a.quick else None, known_from=prev), scope, prev=prev, scan_id=store.next_live_id(), mode="live")
        store.save_scan(res, label=f"Live scan of {', '.join(scope.seed_domains)}")
    print(json.dumps(res if a.json else res["summary"], indent=2))


def monitor(a):
    """Continuous monitoring: the same gentle scan, repeated, with alerts on what changed.
    Real targets: quick DNS-only checks at most every 5 min, full discovery at most every 30 min; only the team's own lab may go faster."""
    import threading
    import time as _t
    from .collectors.live import LiveSource

    def load():
        if a.domain:
            return Scope.quick(a.domain, a.public_test_site, a.authorised_by)
        return Scope.load(a.live)
    scope = load()
    lab = all(s.endswith(Scope.RESERVED_TLDS) for s in scope.seed_domains)
    # Real targets: a quick check is DNS-only (about 300 lookups, mostly answered from resolver caches,
    # nothing sent to the bank's web servers, no certificate-log queries), so every 5 min is gentle.
    # Full discovery queries crt.sh / Cert Spotter: at most every 30 min (2 crt.sh queries per scan;
    # Cert Spotter is a fallback with its own shared hourly budget of 10 queries).
    q_floor, f_floor = (0, 1) if lab else (5, 30)
    every, full_every = max(a.every, q_floor), max(a.full_every, f_floor)
    if every != a.every:
        print(f"[monitor] quick-check interval raised to {every:g} min: the minimum for this target (keeps it gentle)")
    if full_every != a.full_every:
        print(f"[monitor] full-scan interval raised to {full_every:g} min: the minimum for this target")
    label = f"Live scan of {', '.join(scope.seed_domains)}"
    BACK_TO_BACK_GAP_S = float(os.environ.get("TRACE_BACK_TO_BACK_GAP", "5"))
    n = 0
    beat = {"state": "scanning", "next_at": None}
    stop = threading.Event()

    def heartbeat():   # tells the dashboard this target is monitored live, every 20 s
        while not stop.is_set():
            try:
                store.monitor_heartbeat(label, every, beat["state"], beat["next_at"])
            except Exception:  # noqa: BLE001  (database busy: try again next beat)
                pass
            stop.wait(20)
    threading.Thread(target=heartbeat, daemon=True).start()
    print(f"[monitor] watching {', '.join(scope.seed_domains)}: quick check every {every:g} min, full scan every {full_every:g} min. Ctrl+C to stop.")
    store.take_stop_request(label)   # an old stop request must not stop this new monitor

    def stop_asked() -> bool:
        if store.take_stop_request(label):
            print("[monitor] stop requested from the dashboard")
            return True
        return False
    last_full = 0.0
    try:
        while True:
            n += 1
            scope = load()
            prev = store.previous_live(scope.seed_domains)
            full = not prev or prev.get("engine_version") != ENGINE_VERSION or _t.time() - last_full >= full_every * 60
            kind = "full scan" if full else "quick check"
            beat.update(state="scanning", next_at=None)
            store.monitor_heartbeat(label, every, "scanning", None)
            started = _t.strftime("%H:%M:%S")
            res = run(LiveSource(quick_from=None if full else prev, known_from=prev), scope, prev=prev, scan_id=store.next_live_id(), mode="live")
            if full:
                last_full = _t.time()
            store.save_scan(res, label=label)
            if os.environ.get("TRACE_AGENT_AUTO", "1") != "0":
                # The agent re-checks this scan's uncertain findings by itself (same guardrails: DNS only on a real bank).
                try:
                    from . import agent
                    tools, _ = agent.tools_for(res)
                    inv = agent.investigate(res, tools)
                    store.save_investigation(inv)
                    sm = inv["summary"]
                    print(f"  agent: {sm['cases']} findings re-checked in {sm['steps']} steps, {sm['confirmed']} confirmed, "
                          f"{sm['needs_human']} need a human, {sm['guardrail_stops']} guardrail stops, {sm['web_requests']} web requests")
                except Exception as e:  # noqa: BLE001  (the monitor never stops because of the agent)
                    print(f"  agent skipped: {type(e).__name__}: {e}")
            # Keep the history small: a quick check that found nothing is replaced by the next one.
            # Full scans and every scan that found a change are kept.
            if prev and prev.get("scan_kind") == "quick" and not prev.get("changes"):
                store.delete_scans([prev["scan_id"]])
            alerts = [c for c in res["changes"] if c["severity"] in ("high", "medium")]
            print(f"[monitor] {started} {kind} {res['scan_id']} ({res['summary'].get('duration_s')} s): {res['summary']['assets']} assets, "
                  f"{len(res['changes'])} changes, {len(alerts)} alerts" + (f" ({res['baseline_note']})" if res.get("baseline_note") else ""))
            for c in alerts:
                print(f"  ALERT [{c['severity']}] {c['detail']}")
            if alerts and notify.channels():
                out = notify.send(alerts, ", ".join(scope.seed_domains), res["scan_id"])
                if out["sent"]:
                    print(f"  alerts sent to {', '.join(out['sent'])}")
                for f in out["failed"]:
                    print(f"  could not send alert: {f}")
            if a.rounds and n >= a.rounds:
                return
            # "Back-to-back" (--every 0, own lab only) still leaves a 5 s breather: a lab check takes
            # well under a second, and without it the loop would write thousands of scans a minute.
            wait_s = every * 60 if every else BACK_TO_BACK_GAP_S
            beat.update(state="waiting", next_at=_t.time() + wait_s)
            store.monitor_heartbeat(label, every, "waiting", beat["next_at"])
            if stop_asked():
                return
            end = _t.time() + wait_s
            while _t.time() < end:            # wait in 1 s steps so a stop from the dashboard is quick
                _t.sleep(min(1.0, max(0.0, end - _t.time())))
                if stop_asked():
                    return
    except KeyboardInterrupt:
        print("\n[monitor] stopped")
    finally:
        stop.set()
        store.monitor_stop(label)


if __name__ == "__main__":
    main()
