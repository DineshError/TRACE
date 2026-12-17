import pytest


@pytest.fixture(autouse=True)
def _own_cert_spotter_budget(monkeypatch, tmp_path):
    """Each test gets a fresh Cert Spotter budget, so tests never use up (or depend on) the real one."""
    monkeypatch.setenv("TRACE_CERTSPOTTER_BUDGET", str(tmp_path / "certspotter_budget.json"))