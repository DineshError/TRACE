"""Investigation Agent: plan, act, observe, decide on a scan's uncertain findings, inside the guardrails."""
import base64
import json
from pathlib import Path

from trace_easm import agent
from trace_easm.collectors.lab import LabSource
from trace_easm.pipeline import run
from trace_easm.scope import Scope

from test_local_lab import lab  # noqa: F401  (simulated own-lab containers)

LAB = Path("lab/acme_lab")


def _acme():
    s = Scope.load(LAB / "scope.yaml")
    r1 = run(LabSource(LAB / "scan_1.json"), s, scan_id="lab_scan_1", mode="lab")
    return run(LabSource(LAB / "scan_2.json"), Scope.load(LAB / "scope.yaml"), prev=r1, scan_id="lab_scan_2", mode="lab")


def by_target(out):
    return {c["target"]: c for c in out["cases"]}


def test_acme_replay_confirms_the_takeover_and_never_claims_what_it_cannot_see():
    r = _acme()
    tools, _ = agent.tools_for(r)
    assert tools.label == "recorded lab data"
    before = json.dumps(r, sort_keys=True)
    out = agent.investigate(r, tools)
    assert json.dumps(r, sort_keys=True) == before                  # the scan's own results are never changed
    c = by_target(out)
    assert c["promo.acme-lab.example"]["verdict"] == "Confirmed"
    likely = [x for x in out["cases"] if x["kind"] == "CVE marked Likely"]
    assert likely and all(x["verdict"] == "Needs a human" for x in likely)
    assert all("exploit" in x["summary"] for x in likely)
    wp = [x for x in likely if "21661" in x["target"]][0]
    assert "does not show it" in wp["summary"]                       # a version the header does not show is not "confirmed"
    assert out["summary"]["exploit_requests"] == 0
    for x in out["cases"]:
        assert x["steps"] or x["verdict"] in ("Needs a human", "Could not check")
        for s in x["steps"]:
            assert s["plan"].startswith("Need to know:") and s["result"]


class FakeRes:
    """Public DNS as it answered for a real bank (passive): a dangling CNAME, no CAA, a 1024-bit DKIM key."""
    def __init__(self, k1024):
        self.k = k1024
        self.asked = []

    def __call__(self, host):
        return None

    def q(self, host, rtype):
        return self.q_strict(host, rtype)

    def q_strict(self, host, rtype):
        self.asked.append((host, rtype))
        if rtype == "CNAME" and host == "remit.bank.example":
            return ["bank-remit.cdnz.example"]
        if rtype == "CAA":
            return []
        if rtype == "TXT" and host == "s1._domainkey.bank.example":
            return [f"v=DKIM1; k=rsa; p={self.k}"]
        return []

    def status_of(self, name):
        self.asked.append((name, "A"))
        return "NXDOMAIN" if name == "bank-remit.cdnz.example" else "NOERROR"

    def domain_registered(self, name):
        self.asked.append((name, "NS"))
        return True


class FakeSource:
    timeout = 5

    def __init__(self, res):
        self.res = res
        self.local_map = {}

    def resolver(self):
        return self.res

    def _get(self, *a, **k):
        raise AssertionError("a web request was sent to a passive-only target")


def test_real_bank_is_dns_only_and_the_guardrail_stop_is_logged():
    k = base64.b64encode(bytes(162)).decode()              # a 1024-bit RSA public key is 162 bytes in DER
    res = FakeRes(k)
    scope = Scope.quick("bank.example")                     # no authorisation: passive only
    tools = agent.LiveTools(FakeSource(res), scope)
    result = {"scan_id": "live_9", "seed_domains": ["bank.example"],
              "assets": [{"host": "remit.bank.example", "environment": "Production"},
                         {"host": "uat.bank.example", "environment": "UAT"}],
              "takeovers": [{"host": "remit.bank.example", "cname": "bank-remit.cdnz.example", "vendor": "cdnz.example",
                             "takeover_prone": False, "verify": True}],
              "exposures": [{"type": "caa_missing", "host": "bank.example", "title": "No CAA record on bank.example"},
                            {"type": "dkim_weak_key", "host": "bank.example",
                             "title": "DKIM key s1._domainkey.bank.example is about 1024-bit RSA; 2048-bit is recommended"},
                            {"type": "nonprod_public", "host": "uat.bank.example", "title": "UAT reachable"}]}
    out = agent.investigate(result, tools)
    c = by_target(out)
    tk = c["remit.bank.example"]
    assert tk["verdict"] == "Needs a human" and "registered by someone" in tk["summary"]
    assert [s["command"] for s in tk["steps"]] == ["dig +short CNAME remit.bank.example",
                                                   "dig bank-remit.cdnz.example | grep status", "dig +short NS cdnz.example"]
    mail = [x for x in out["cases"] if x["kind"] == "Mail and certificate gap"]
    assert {x["verdict"] for x in mail} == {"Confirmed"}
    assert any("1024-bit" in x["summary"] for x in mail)
    uat = c["uat.bank.example"]
    assert uat["verdict"] == "Needs a human"
    assert any(s.get("guardrail") and "passive only" in s["result"] for s in uat["steps"])
    assert out["summary"]["web_requests"] == 0 and out["summary"]["guardrail_stops"] == 1
    assert out["summary"]["dns_queries"] == len(res.asked)


def test_dns_failure_is_never_read_as_fixed():
    class Broken(FakeRes):
        def q_strict(self, host, rtype):
            return None
    tools = agent.LiveTools(FakeSource(Broken("")), Scope.quick("bank.example"))
    out = agent.investigate({"scan_id": "x", "assets": [], "exposures": [{"type": "caa_missing", "host": "bank.example", "title": ""}]}, tools)
    assert out["cases"][0]["verdict"] == "Could not check"


def test_own_lab_agent_checks_live_containers_only(lab):  # noqa: F811
    src, log, outside = lab
    r = run(src, Scope.load("scopes/local-lab.yaml"), scan_id="lab", mode="live")
    scope = Scope.load("scopes/local-lab.yaml")
    scope.verify_ownership([])
    n = len(log)
    out = agent.investigate(r, agent.LiveTools(src, scope))
    c = by_target(out)
    uat = c["uat.trace-lab.internal"]
    assert uat["verdict"] == "Confirmed" and any(s["command"].startswith("curl -sI http://uat.trace-lab.internal/") for s in uat["steps"])
    leads = [x for x in out["cases"] if x["kind"] == "Threat-intel lead"]
    assert leads and all(x["verdict"] in ("Needs a human", "Raised", "Downgraded") for x in leads)
    likely = [x for x in out["cases"] if x["kind"] == "CVE marked Likely"]
    assert all(x["verdict"] in ("Needs a human", "Downgraded") for x in likely)
    assert out["summary"]["web_requests"] == len(log) - n                       # every web request counted
    assert {u.split("/")[2] for u, _ in log[n:]} <= {"127.0.0.1:18081", "127.0.0.1:18082", "127.0.0.1:18083", "127.0.0.1:18084"}
    assert not any("passwd" in u or ".." in u or "%2e" in u.lower() for u, _ in log[n:])
    assert outside == []


def test_api_needs_the_key_and_stores_the_result(tmp_path, monkeypatch):
    monkeypatch.setenv("TRACE_DEMO_KEY", "k" * 24)
    from fastapi.testclient import TestClient
    from trace_easm import api, store
    monkeypatch.setattr(store, "DB", tmp_path / "t.db")
    with TestClient(api.app) as cl:
        sid = "lab_scan_2" if store.get_scan("lab_scan_2") else "lab_scan_1"
        assert cl.post(f"/api/scans/{sid}/investigate").status_code in (401, 403)
        r = cl.post(f"/api/scans/{sid}/investigate", headers={"X-Trace-Key": "k" * 24})
        assert r.status_code == 200 and r.json()["summary"]["exploit_requests"] == 0
        got = cl.get(f"/api/scans/{sid}/investigation").json()
        assert got["cases"] == r.json()["cases"]


def test_monitor_runs_the_agent_after_each_scan_and_never_stops_because_of_it(monkeypatch, capsys, tmp_path):
    from trace_easm import __main__ as M, store
    monkeypatch.setattr(store, "DB", tmp_path / "m.db")
    saved = []

    def fake_run(source, scope, prev=None, scan_id="", mode="live"):
        return {"scan_id": scan_id, "summary": {"assets": 0, "duration_s": 1}, "changes": [], "baseline_note": None, "mode": "live",
                "engine_version": M.ENGINE_VERSION, "seed_domains": scope.seed_domains, "assets": [], "exposures": []}
    monkeypatch.setattr(M, "run", fake_run)
    monkeypatch.setattr(M.store, "save_investigation", lambda inv: saved.append(inv["scan_id"]))
    monkeypatch.setattr("sys.argv", ["trace_easm", "monitor", "--live", "scopes/local-lab.yaml", "--every", "0", "--rounds", "2"])
    M.main()
    assert len(saved) == 2 and "agent: 0 findings re-checked" in capsys.readouterr().out
    monkeypatch.setattr(agent, "investigate", lambda *a, **k: 1 / 0)
    monkeypatch.setattr("sys.argv", ["trace_easm", "monitor", "--live", "scopes/local-lab.yaml", "--every", "0", "--rounds", "2"])
    M.main()
    assert capsys.readouterr().out.count("agent skipped: ZeroDivisionError") == 2


def test_a_look_alike_is_never_raised_just_for_existing():
    class R(FakeRes):
        def q_strict(self, host, rtype):
            self.asked.append((host, rtype))
            if rtype == "NS":
                return {"bank.example": ["ns1.bankdns.example."], "bank-online.example": ["ns1.bankdns.example."],
                        "bank-login.example": ["ns1.cheap-host.example."]}.get(host, [])
            return []

        def status_of(self, name):
            return "NOERROR"
    tools = agent.LiveTools(FakeSource(R("")), Scope.quick("bank.example"))
    leads = [{"id": f"l{i}", "status": "Lead", "title": f"Look-alike site {d}", "indicators": {"domains": [d]}, "sources": ["ct"]}
             for i, d in enumerate(["bank-online.example", "bank-login.example"])]
    out = agent.investigate({"scan_id": "x", "seed_domains": ["bank.example"], "assets": [], "exposures": [],
                             "threat_intel": {"leads": leads}}, tools)
    v = {c["target"]: c for c in out["cases"]}
    assert v["Look-alike site bank-online.example"]["verdict"] == "Downgraded"          # same DNS as the bank: its own
    other = v["Look-alike site bank-login.example"]
    assert other["verdict"] == "Needs a human" and "not proof of abuse" in other["summary"]
    assert out["summary"]["raised"] == 0 and out["summary"]["web_requests"] == 0
