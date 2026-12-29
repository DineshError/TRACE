"""TRACE_DEMO_KEY locks every action that changes something; reading stays open."""
from fastapi.testclient import TestClient


def client(monkeypatch, tmp_path, key):
    monkeypatch.setenv("TRACE_DB", str(tmp_path / "t.db"))
    if key:
        monkeypatch.setenv("TRACE_DEMO_KEY", key)
    else:
        monkeypatch.delenv("TRACE_DEMO_KEY", raising=False)
    import importlib
    import trace_easm.store as st
    importlib.reload(st)
    import trace_easm.api as api
    importlib.reload(api)
    return TestClient(api.app)


def test_without_the_key_nothing_can_be_changed(monkeypatch, tmp_path):
    c = client(monkeypatch, tmp_path, "s3cret-demo")
    for url, body in [("/api/scans", {"mode": "lab", "step": 1}), ("/api/demo/reset", {}), ("/api/lab/add-dev", {}),
                      ("/api/monitors/lab/start", {}), ("/api/monitors/bank/stop", {}),
                      ("/api/feedback", {"scan_id": "x", "target": "y", "label": "confirm"})]:
        assert c.post(url, json=body).status_code == 403, url
        assert c.post(url, json=body, headers={"X-Trace-Key": "wrong"}).status_code == 403, url
    m = c.get("/api/monitors").json()
    assert m["controls"] is False and m["key_ok"] is False
    assert c.get("/api/health").status_code == 200


def test_with_the_key_actions_work(monkeypatch, tmp_path):
    c = client(monkeypatch, tmp_path, "s3cret-demo")
    h = {"X-Trace-Key": "s3cret-demo"}
    assert c.post("/api/scans", json={"mode": "lab", "step": 1}, headers=h).status_code == 200
    assert c.get("/api/monitors", headers=h).json()["key_ok"] is True


def test_no_key_configured_keeps_old_behaviour(monkeypatch, tmp_path):
    c = client(monkeypatch, tmp_path, None)
    assert c.post("/api/scans", json={"mode": "lab", "step": 1}).status_code == 200


def test_real_bank_scans_need_the_key_to_be_seen(tmp_path, monkeypatch):
    """Findings on a real organisation may be unfixed: with the demo key set, only an unlocked browser sees them."""
    monkeypatch.setenv("TRACE_DEMO_KEY", "r" * 24)
    from fastapi.testclient import TestClient
    from trace_easm import api, store
    monkeypatch.setattr(store, "DB", tmp_path / "rb.db")
    store.save_scan({"scan_id": "live_1", "mode": "live", "seed_domains": ["realbank.co.in"], "observed_at": "2026-12-29T00:00:00Z",
                     "summary": {"assets": 1}, "assets": []}, label="Live scan of realbank.co.in")
    store.save_scan({"scan_id": "live_2", "mode": "live", "seed_domains": ["trace-lab.internal"], "observed_at": "2026-12-29T00:00:01Z",
                     "summary": {"assets": 4}, "assets": []}, label="Own lab")
    with TestClient(api.app) as cl:
        ids = {s["id"] for s in cl.get("/api/scans").json()}
        assert "live_1" not in ids and "live_2" in ids
        assert cl.get("/api/scans/live_1").status_code == 403
        assert cl.get("/api/scans/live_1/investigation").status_code == 403
        assert cl.get("/api/scans/live_2").status_code == 200
        h = {"X-Trace-Key": "r" * 24}
        assert "live_1" in {s["id"] for s in cl.get("/api/scans", headers=h).json()}
        assert cl.get("/api/scans/live_1", headers=h).status_code == 200


def test_lab_scans_stay_public(tmp_path, monkeypatch):
    from trace_easm import api
    assert not api._real_bank(["acme-lab.example"], "lab") and not api._real_bank(["acme-lab.example"], "live")
    assert not api._real_bank(["trace-lab.internal"]) and api._real_bank(["au.bank.in", "aubank.in"])
