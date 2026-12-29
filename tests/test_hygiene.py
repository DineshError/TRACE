"""Email-security and certificate checks: passive, and honest about what DNS cannot prove."""
import base64

from trace_easm.engines import compliance, hygiene

AT = "2026-12-28T10:00:00Z"
SEED = "demo-bank.example"


def obs_with(txt=(), dmarc=(), caa=(), dkim=None, mx=("mx.demo-bank.example",), ct=()):
    return {"observed_at": AT, "ct": list(ct),
            "dns": {SEED: {"A": ["203.0.113.1"], "MX": list(mx), "TXT": list(txt) if txt is not None else []}},
            "mail": {SEED: {"txt": None if txt is None else list(txt), "dmarc": None if dmarc is None else list(dmarc),
                            "caa": None if caa is None else list(caa), "dkim": dkim or {}}}}


def types(obs):
    e = hygiene.email_security(obs, [SEED])
    return {x["type"] for x in hygiene.exposures(e, {"hosts": [], "wildcards": []}, obs)}, e


def test_weak_mail_policy_is_found_with_the_record_as_evidence():
    key1024 = base64.b64encode(b"x" * 162).decode()
    t, e = types(obs_with(txt=['v=spf1 include:_spf.mail.example ~all'], dmarc=['v=DMARC1; p=none; rua=mailto:d@demo-bank.example'],
                          caa=[], dkim={"selector1": [f'v=DKIM1; k=rsa; p={key1024}']}))
    assert {"spf_softfail", "dmarc_none", "caa_missing", "dkim_weak_key"} <= t
    d = e["domains"][0]
    assert d["dmarc"]["status"] == "Monitor only" and d["spf"]["policy"] == "Soft fail (~all)"
    ex = [x for x in hygiene.exposures(e, {"hosts": [], "wildcards": []}, obs_with()) if x["type"] == "dmarc_none"][0]
    assert ex["evidence"][0]["source"] == "dns_dmarc" and "p=none" in ex["evidence"][0]["raw"] and ex["domain_level"]


def test_strong_policy_gives_no_findings():
    t, e = types(obs_with(txt=['v=spf1 include:_spf.mail.example -all'], dmarc=['v=DMARC1; p=reject; rua=mailto:d@x.example'],
                          caa=['0 issue "letsencrypt.org"']))
    assert t == set() and e["domains"][0]["dmarc"]["status"] == "Enforced"


def test_missing_records_are_reported():
    t, _ = types(obs_with(txt=[], dmarc=[], caa=[]))
    assert {"spf_missing", "dmarc_missing", "caa_missing"} <= t


def test_a_failed_dns_lookup_is_never_called_missing():
    t, e = types(obs_with(txt=None, dmarc=None, caa=None))
    assert t == set()
    assert e["domains"][0]["spf"]["status"].startswith("Not checked") and e["domains"][0]["dmarc"]["status"].startswith("Not checked")


def test_dkim_not_found_is_not_a_finding():
    t, e = types(obs_with(txt=['v=spf1 -all'], dmarc=['v=DMARC1; p=reject'], caa=['0 issue "x"'], dkim={"default": [], "google": []}))
    assert t == set() and e["domains"][0]["dkim"]["status"] == "Not found at common selectors"
    assert "not proof" in e["domains"][0]["dkim"]["note"]


def test_split_txt_strings_are_joined():
    t, e = types(obs_with(txt=['v=spf1 include:a.example" "include:b.example -all'], dmarc=['v=DMARC1; p=reject'], caa=['0 issue "x"']))
    assert t == set() and e["domains"][0]["spf"]["record"].endswith("include:b.example -all")


def test_lab_replay_without_mail_data_is_not_checked():
    e = hygiene.email_security({"observed_at": AT, "dns": {}}, [SEED])
    assert e["checked"] is False and e["domains"] == []


def test_certificates_expired_expiring_renewed_and_wildcard():
    host = lambda h: {"host": h}
    ct = [
        {"id": "c1", "sans": ["old." + SEED], "wildcards": [], "not_after": "2026-11-01T00:00:00"},           # expired
        {"id": "c2", "sans": ["soon." + SEED], "wildcards": [], "not_after": "2027-01-05T00:00:00"},          # 8 days left
        {"id": "c3", "sans": ["ok." + SEED], "wildcards": [], "not_after": "2026-11-01T00:00:00"},
        {"id": "c4", "sans": ["ok." + SEED], "wildcards": [], "not_after": "2027-03-01T00:00:00"},            # renewed
        {"id": "c5", "sans": [SEED], "wildcards": ["*." + SEED], "not_after": "2027-06-01T00:00:00"},         # wildcard
    ]
    obs = {"observed_at": AT, "ct": ct, "dns": {}}
    c = hygiene.certificates(obs, [host("old." + SEED), host("soon." + SEED), host("ok." + SEED)], [SEED])
    ex = {x["key"]: x for x in hygiene.exposures({"domains": []}, c, obs)}
    # old.* is covered by the valid wildcard, so nothing is expired
    assert "cert_no_valid@" + SEED not in ex
    c2 = hygiene.certificates({"observed_at": AT, "ct": ct[:4], "dns": {}}, [host("old." + SEED), host("soon." + SEED), host("ok." + SEED)], [SEED])
    ex2 = {x["key"]: x for x in hygiene.exposures({"domains": []}, c2, obs)}
    # one summary per domain, never one finding per host, and always "needs verification"
    nv = ex2["cert_no_valid@" + SEED]
    assert nv["hosts"] == ["old." + SEED] and "needs verification" in nv["title"] and nv["severity"] <= 0.2
    assert ex2["cert_expiring@" + SEED]["hosts"] == ["soon." + SEED]
    assert not any(k.startswith(("cert_expired@", "cert_expiring@old", "cert_expiring@ok")) for k in ex2)
    assert "cert_wildcard@" + SEED in ex and ex["cert_wildcard@" + SEED]["evidence"][0]["source"] == "certificate_transparency"


def test_many_expired_hosts_become_one_finding():
    ct = [{"id": f"c{i}", "sans": [f"h{i}." + SEED], "wildcards": [], "not_after": "2026-11-01T00:00:00"} for i in range(150)]
    obs = {"observed_at": AT, "ct": ct, "dns": {}}
    c = hygiene.certificates(obs, [{"host": f"h{i}." + SEED} for i in range(150)], [SEED])
    ex = [x for x in hygiene.exposures({"domains": []}, c, obs) if x["type"].startswith("cert_")]
    assert len(ex) == 1 and len(ex[0]["hosts"]) == 150 and len(ex[0]["evidence"]) == 5


def test_mail_findings_map_to_rbi_secure_mail_and_anti_phishing():
    obs = obs_with(txt=[], dmarc=[], caa=[])
    e = hygiene.email_security(obs, [SEED])
    res = {"exposures": hygiene.exposures(e, {"hosts": [], "wildcards": []}, obs)}
    ctl = {c["section"]: c for c in compliance.assess(res)["controls"]}
    assert ctl["O"]["count"] >= 2 and ctl["V"]["count"] >= 1 and ctl["G"]["count"] == 1


def test_live_scan_scores_mail_findings_and_quick_scan_keeps_them(monkeypatch):
    import httpx
    from tests.test_real_scan_fixes import SEED as S, Net, make_source
    from trace_easm.pipeline import run
    from trace_easm.scope import Scope
    net = Net(a={S: "10.0.0.1", "www." + S: "203.0.113.10"})
    crt = lambda p: httpx.Response(200, request=httpx.Request("GET", "https://crt.sh/"),
                                   json=[{"id": 1, "name_value": "www." + S, "not_after": "2027-06-01T00:00:00"}])
    src, _ = make_source(net, monkeypatch, crt=crt)
    full = run(src, Scope.quick(S), scan_id="f", mode="live")
    keys = {f["key"] for f in full["findings"]}
    assert "dmarc_missing@" + S in keys and full["email_security"]["checked"]
    __import__("json").dumps(full)   # stored as JSON
    assert not any(str(e["key"]).startswith("dmarc") for e in full["attack_graph"]["edges"])
    src.quick_from, src.quick = full, True
    q = run(src, Scope.quick(S), prev=full, scan_id="q", mode="live")
    assert "dmarc_missing@" + S in {f["key"] for f in q["findings"]} and q["email_security"] == full["email_security"]


def test_results_are_plain_json():
    import json
    obs = obs_with(txt=['v=spf1 ~all'], dmarc=['v=DMARC1; p=none'], caa=[])
    e = hygiene.email_security(obs, [SEED])
    json.dumps({"e": e, "x": hygiene.exposures(e, {"hosts": [], "wildcards": []}, obs)})
