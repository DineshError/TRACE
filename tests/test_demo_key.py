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
