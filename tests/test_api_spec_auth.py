from trace_easm.engines.apis import inventory


def _run(spec=None, js=None):
    import json
    obs = {"observed_at": "2026-12-29T00:00:00Z", "js": js or {}, "archive": [],
           "probes": {"h.example": {"/openapi.json": {"body": json.dumps(spec)}}} if spec else {}}
    return {a["endpoint"].split("://")[1]: a for a in inventory(obs, {"h.example"}, {})}


def test_spec_wide_security_applies_to_every_path_unless_an_operation_overrides_it():
    spec = {"openapi": "3.0.0", "info": {"version": "1"},
            "components": {"securitySchemes": {"b": {"type": "http", "scheme": "bearer"}, "k": {"type": "apiKey"}}},
            "security": [{"b": []}],
            "paths": {"/api/a": {"get": {}}, "/api/open": {"get": {"security": []}}, "/api/k": {"get": {"security": [{"k": []}]}}}}
    a = _run(spec)
    assert a["h.example/api/a"]["auth"] == "Bearer token"
    assert a["h.example/api/open"]["auth"] == "None declared in spec"
    assert a["h.example/api/k"]["auth"] == "API key"


def test_same_host_paths_in_a_script_are_found_and_merged_with_the_spec():
    spec = {"openapi": "3.0.0", "paths": {"/api/v1/a": {"get": {}}}}
    a = _run(spec, {"http://h.example/app.js": 'fetch("/api/v1/a"); fetch("/api/v1/hidden"); x="/images/logo.png"'})
    assert a["h.example/api/v1/a"]["documented"] and not a["h.example/api/v1/a"]["shadow"]
    assert a["h.example/api/v1/hidden"]["shadow"]
    assert not any("logo" in k for k in a)
