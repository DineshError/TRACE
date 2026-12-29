"""Asset attribution: is this host ours?

1. Feature extraction compares each candidate with the known inventory.
2. Labelling functions (weak supervision) vote on ownership; a small
   Dawid-Skene-style label model learns how much to trust each one from their
   agreement, so no hand-labelled data is needed.
3. A logistic regression is trained on the features with those weak labels.
   For a linear model, SHAP values are exact: w_i * (x_i - mean_i). These are
   the reasons shown in the evidence drawer.
4. Confidence is calibrated with an isotonic map fitted on analyst-labelled
   data (in the lab: cross-validated against ground truth; see benchmark/).
"""
from __future__ import annotations

import json
import re
import warnings
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression

from ..models import ev
from ..util import apex_of, text_of

FEATURES = ["apex_match", "cert_shared", "analytics_match", "favicon_match", "org_asn", "shared_asn",
            "registrant_match", "ns_match", "page_similarity", "name_similarity"]
LABELS = {
    "apex_match": "Same registered domain as a seed",
    "cert_shared": "Shares a TLS certificate with a known asset",
    "analytics_match": "Same analytics ID as known assets",
    "favicon_match": "Same favicon hash as known assets",
    "org_asn": "Hosted in the organisation's own network (ASN)",
    "shared_asn": "Hosted in a network shared with known assets",
    "registrant_match": "Same domain registrant",
    "ns_match": "Same DNS nameservers",
    "page_similarity": "Page content similar to known assets",
    "name_similarity": "Name resembles the organisation's domain",
}
NEG = {   # how a signal reads when this host has the opposite value
    "apex_match": "Different registered domain from the seeds",
    "cert_shared": "Shares no certificate with known assets",
    "analytics_match": "Different analytics ID from known assets",
    "favicon_match": "Different favicon from known assets",
    "org_asn": "Not in the organisation's own network",
    "shared_asn": "Not in a network shared with known assets",
    "registrant_match": "Different domain registrant",
    "ns_match": "Different DNS name servers",
}
GA_RE = re.compile(r"G-[A-Z0-9]{6,}|UA-\d+-\d+|GTM-[A-Z0-9]+")
CALIB_FILE = Path(__file__).resolve().parents[2] / "intel" / "calibration_attribution.json"


def _ngrams(s, n=3):
    s = f"  {s}  "
    return {s[i:i + n] for i in range(len(s) - n + 1)}


def _jaccard(a, b):
    A, B = _ngrams(a), _ngrams(b)
    return len(A & B) / max(1, len(A | B))


def build_features(obs: dict, scope, hosts: list[str]) -> tuple[np.ndarray, list[dict], list[list]]:
    http, dns, asn, rdap = obs["http"], obs["dns"], obs["asn"], obs["rdap"]
    at = obs["observed_at"]
    ref = [h for h in scope.inventory if h in http or h in dns]
    seed_apexes = set(scope.seed_domains)
    ref_certs = set()
    for c in obs["ct"]:
        if any(s in ref for s in c["sans"]):
            ref_certs.add(c["id"])
    host_certs = {}
    for c in obs["ct"]:
        for s in c["sans"]:
            host_certs.setdefault(s, set()).add(c["id"])
    ref_ga = set()
    for h in ref:
        ref_ga |= set(GA_RE.findall(http.get(h, {}).get("html", "")))
    ref_fav = {http[h]["favicon_mmh3"] for h in ref if h in http and http[h].get("favicon_mmh3")}
    ref_asn = {asn[ip]["asn"] for h in ref for ip in dns.get(h, {}).get("A", []) if ip in asn}
    kw = scope.keywords
    seed_reg = {rdap[a]["registrant_org"] for a in seed_apexes if a in rdap}
    seed_ns = set()
    for a in seed_apexes:
        seed_ns |= set(dns.get(a, {}).get("NS", [])) | set(rdap.get(a, {}).get("ns", []))
    texts = {h: text_of(http[h]) for h in set(hosts) | set(ref) if h in http}
    # Passive scans fetch no pages, and some pages are blank: never let an empty
    # vocabulary stop the scan (page similarity is then simply 0).
    corpus = [t for t in texts.values() if re.search(r"\w\w", t or "")]
    vec = TfidfVectorizer(ngram_range=(1, 2), min_df=1).fit(corpus or ["no page text collected"])
    ref_docs = [texts[h] for h in ref if h in texts]
    ref_mat = vec.transform(ref_docs) if ref_docs else None

    X, raw, evid = [], [], []
    for h in hosts:
        f, e = {}, []
        ap = apex_of(h)
        f["apex_match"] = 1.0 if ap in seed_apexes else 0.0
        if f["apex_match"]:
            e.append(ev("dns", f"{h} is under seed domain {ap}", at))
        shared = (host_certs.get(h, set()) & ref_certs)
        f["cert_shared"] = 1.0 if (shared and h not in ref) else 0.0
        if f["cert_shared"]:
            cid = sorted(shared)[0]
            other = [s for c in obs["ct"] if c["id"] == cid for s in c["sans"] if s != h]
            e.append(ev("certificate_transparency", f"Certificate {cid} covers {h} and {', '.join(other)}", at))
        html = http.get(h, {}).get("html", "")
        ids = set(GA_RE.findall(html))
        f["analytics_match"] = 1.0 if ids & ref_ga else (-1.0 if ids else 0.0)
        if ids:
            e.append(ev("html", f"Analytics ID {', '.join(sorted(ids))}", at))
        fav = http.get(h, {}).get("favicon_mmh3")
        f["favicon_match"] = 1.0 if fav in ref_fav else 0.0
        if f["favicon_match"]:
            e.append(ev("favicon_hash", f"mmh3 {fav} matches known assets", at))
        ips = dns.get(h, {}).get("A", [])
        orgs = [asn[ip] for ip in ips if ip in asn]
        f["org_asn"] = 1.0 if any(any(k in o["org"].lower() for k in kw) for o in orgs) else 0.0
        f["shared_asn"] = 1.0 if any(o["asn"] in ref_asn for o in orgs) else 0.0
        if orgs:
            e.append(ev("asn", f"{ips[0]} in AS{orgs[0]['asn']} {orgs[0]['org']}", at))
        reg = rdap.get(ap, {}).get("registrant_org")
        f["registrant_match"] = 1.0 if reg and reg in seed_reg else (-1.0 if reg and reg not in ("Privacy Service",) and seed_reg else 0.0)
        if reg:
            e.append(ev("rdap", f"Registrant of {ap}: {reg}", at))
        ns = set(dns.get(ap, {}).get("NS", [])) | set(rdap.get(ap, {}).get("ns", []))
        f["ns_match"] = 1.0 if ns & seed_ns else (-1.0 if ns else 0.0)
        if ref_mat is not None and h in texts and h not in ref:
            sim = float((vec.transform([texts[h]]) @ ref_mat.T).max())
        else:
            sim = 1.0 if h in ref else 0.0
        f["page_similarity"] = round(sim, 3)
        f["name_similarity"] = round(max(_jaccard(ap.split(".")[0], s.split(".")[0]) for s in seed_apexes), 3)
        X.append([f[k] for k in FEATURES])
        raw.append(f)
        evid.append(e)
    return np.array(X, dtype=float), raw, evid


# ------------------------------------------------------------ weak supervision
def labelling_functions(f: dict, http: dict) -> dict[str, int]:
    title = (http or {}).get("title", "").lower()
    return {
        "LF_seed_apex": 1 if f["apex_match"] == 1 else 0,
        "LF_shared_cert": 1 if f["cert_shared"] == 1 else 0,
        "LF_analytics": 1 if f["analytics_match"] == 1 else (-1 if f["analytics_match"] == -1 else 0),
        "LF_registrant": 1 if f["registrant_match"] == 1 else (-1 if f["registrant_match"] == -1 else 0),
        "LF_nameservers": 1 if f["ns_match"] == 1 else (-1 if f["ns_match"] == -1 else 0),
        "LF_org_network": 1 if f["org_asn"] == 1 else 0,
        "LF_brand_copy": -1 if (f["favicon_match"] == 1 and f["analytics_match"] != 1 and f["apex_match"] == 0 and f["registrant_match"] != 1) else 0,
        "LF_parked": -1 if re.search(r"parked|for sale", title) else 0,
    }


def label_model(V: np.ndarray, iters: int = 10) -> tuple[np.ndarray, np.ndarray]:
    """Estimate each labelling function's accuracy from agreement with the
    current consensus, then re-weight the votes (log-odds of accuracy)."""
    w = np.ones(V.shape[1])
    for _ in range(iters):
        score = V @ w
        y = np.where(score > 0, 1, np.where(score < 0, -1, 0))
        acc = []
        for j in range(V.shape[1]):
            m = (V[:, j] != 0) & (y != 0)
            a = ((V[m, j] == y[m]).sum() + 1) / (m.sum() + 2)
            acc.append(min(max(a, 0.05), 0.95))
        w = np.log(np.array(acc) / (1 - np.array(acc)))
    p = 1 / (1 + np.exp(-(V @ w)))
    return p, w


def load_calibrator():
    try:
        d = json.loads(CALIB_FILE.read_text())
        return np.array(d["x"]), np.array(d["y"])
    except Exception:
        return None


def calibrate(p: np.ndarray, cal) -> np.ndarray:
    if cal is None:
        return p
    x, y = cal
    return np.interp(p, x, y)


def _has_link(f: dict) -> bool:
    """Any independent ownership signal beyond the name."""
    return (f["cert_shared"] == 1 or f["analytics_match"] == 1 or f["favicon_match"] == 1 or f["org_asn"] == 1
            or f["shared_asn"] == 1 or f["registrant_match"] == 1 or f["ns_match"] == 1 or f["page_similarity"] >= 0.5)


def _say(k: str, v: float) -> str:
    """A signal as it is for this host, not just its name."""
    if k in ("page_similarity", "name_similarity"):
        return f"{LABELS[k]} ({v:.2f})"
    if v == 1:
        return LABELS[k]
    if v == -1:
        return NEG.get(k, f"Not: {LABELS[k].lower()}")
    return f"{LABELS[k]}: no evidence"


def attribute(obs: dict, scope, hosts: list[str], calibrated: bool = True) -> dict:
    X, raw, evid = build_features(obs, scope, hosts)
    lf_rows = [labelling_functions(raw[i], obs["http"].get(h)) for i, h in enumerate(hosts)]
    lf_names = list(lf_rows[0].keys())
    V = np.array([[r[k] for k in lf_names] for r in lf_rows], dtype=float)
    for i, h in enumerate(hosts):           # the known inventory is a hard positive
        if h in scope.inventory:
            V[i, :] = np.where(V[i, :] == 0, 0, 1)
    p_weak, lf_w = label_model(V)
    y = (p_weak > 0.5).astype(int)
    for i, h in enumerate(hosts):
        if h in scope.inventory:
            y[i] = 1
    sw = np.abs(p_weak - 0.5) * 2 + 0.05
    Xt, yt, wt = X, y, sw
    if (y == 0).sum() < 3:
        # Too few negatives to learn from (common on small live scopes). Add
        # pseudo-negatives: profiles of an unrelated domain that shares no
        # ownership signal, the same idea as sampling random CT domains.
        rng = np.random.default_rng(7)
        neg = []
        for _ in range(12):
            f = {k: 0.0 for k in FEATURES}
            f["analytics_match"] = float(rng.choice([0, -1]))
            f["registrant_match"] = float(rng.choice([0, -1]))
            f["ns_match"] = float(rng.choice([0, -1]))
            f["shared_asn"] = float(rng.random() < 0.2)
            f["page_similarity"] = round(float(rng.uniform(0, 0.25)), 3)
            f["name_similarity"] = round(float(rng.uniform(0, 0.35)), 3)
            neg.append([f[k] for k in FEATURES])
        for _ in range(6):  # look-alike names with no ownership link: name similarity alone must not win
            f = {k: 0.0 for k in FEATURES}
            f["name_similarity"] = round(float(rng.uniform(0.5, 1.0)), 3)
            f["ns_match"] = float(rng.choice([0, -1]))
            neg.append([f[k] for k in FEATURES])
        Xt = np.vstack([X, np.array(neg)])
        yt = np.concatenate([y, np.zeros(len(neg), dtype=int)])
        wt = np.concatenate([sw, np.full(len(neg), 0.8)])
    with warnings.catch_warnings():  # newer SciPy warns about an option older scikit-learn passes
        warnings.simplefilter("ignore")
        clf = LogisticRegression(C=1.0, max_iter=2000).fit(Xt, yt, sample_weight=wt)
    p_raw = clf.predict_proba(X)[:, 1]
    # Ownership rule. A name under the organisation's own apex domains is in its
    # DNS by definition. Outside them, a similar name alone is never enough: a
    # phishing site or another company can pick any name. At least one real
    # ownership link is required, otherwise the host stays an unverified candidate.
    gate = []
    for i, h in enumerate(hosts):
        f = raw[i]
        if f["apex_match"] == 1:
            gate.append("own_domain")
            p_raw[i] = max(p_raw[i], 0.95)
        elif h in scope.inventory or not _has_link(f):
            if h not in scope.inventory:
                gate.append("name_only")
                p_raw[i] = min(p_raw[i], 0.4)
            else:
                gate.append("inventory")
        else:
            gate.append("linked")
    cal = load_calibrator() if calibrated else None
    p_cal = calibrate(p_raw, cal)
    for i, g in enumerate(gate):
        if g == "own_domain":
            p_cal[i] = max(p_cal[i], 0.95)
        elif g == "name_only":
            p_cal[i] = min(p_cal[i], 0.4)
    mean = X.mean(axis=0)
    shap = (X - mean) * clf.coef_[0]
    base_logit = float(clf.intercept_[0] + mean @ clf.coef_[0])

    def gate_of(f, h):
        if f["apex_match"] == 1:
            return "own_domain"
        if h in scope.inventory:
            return "inventory"
        return "linked" if _has_link(f) else "name_only"

    def score_of(f, h):
        """The full decision for a feature profile: model, ownership rule, calibration."""
        p = float(clf.predict_proba(np.array([[f[k] for k in FEATURES]]))[0, 1])
        g = gate_of(f, h)
        if g == "own_domain":
            p = max(p, 0.95)
        elif g == "name_only":
            p = min(p, 0.4)
        p = float(calibrate(np.array([p]), cal)[0])
        if g == "own_domain":
            p = max(p, 0.95)
        elif g == "name_only":
            p = min(p, 0.4)
        return p

    def what_if(f, h, now):
        """Counterfactuals: flip each signal that is present (or missing) and re-run the decision."""
        out = []
        for k in FEATURES:
            v = f[k]
            if k in ("page_similarity", "name_similarity"):
                if v < 0.3:
                    continue
                g, verb = dict(f, **{k: 0.0}), "were not similar"
            elif v == 1:
                g, verb = dict(f, **{k: 0.0}), "were not true"
            elif v == -1:
                g, verb = dict(f, **{k: 1.0}), "matched instead"
            else:
                continue
            p = score_of(g, h)
            if abs(p - now) >= 0.05:
                out.append({"feature": k, "label": LABELS[k], "change": verb, "confidence": round(p, 3),
                            "delta": round(p - now, 3), "flips": (p >= 0.5) != (now >= 0.5)})
        return sorted(out, key=lambda d: -abs(d["delta"]))[:4]

    RULE_TEXT = {"own_domain": "Under the organisation's own registered domain, so ownership is at least 95%",
                 "inventory": "Listed in the customer inventory",
                 "linked": "At least one independent ownership link, so the model score is used as is",
                 "name_only": "Only the name links it to the organisation, so ownership is capped at 40%"}
    out = []
    for i, h in enumerate(hosts):
        contrib = sorted(((LABELS[FEATURES[j]], float(shap[i, j])) for j in range(len(FEATURES))), key=lambda t: -t[1])
        known = h in scope.inventory
        out.append({"host": h, "known": known, "p_raw": float(p_raw[i]), "confidence": 1.0 if known else float(p_cal[i]),
                    "weak_label": float(p_weak[i]), "features": raw[i],
                    "reasons": [(n, round(v, 3)) for n, v in contrib if v > 0.01][:5],
                    "against": ([("Only the name links it to the organisation (no shared certificate, network, registrant, DNS or page)", -1.0)]
                                if gate[i] == "name_only" else []) +
                               # worded from the host's own value ("Not: same name servers", "...: no evidence"), so a
                               # reason against ownership never reads like a match
                               [(_say(FEATURES[j], raw[i][FEATURES[j]]), round(float(shap[i, j]), 3))
                                for j in sorted(range(len(FEATURES)), key=lambda j: shap[i, j]) if shap[i, j] < -0.01][:3],
                    "ownership_rule": gate[i],
                    "explain": {"method": "Exact SHAP values for a linear model: each signal's weight times how far this host is from the average host, in log-odds",
                                "base": round(float(1 / (1 + np.exp(-base_logit))), 3),
                                "model_score": round(float(clf.predict_proba(X[i:i + 1])[0, 1]), 3),
                                "contributions": [[_say(FEATURES[j], raw[i][FEATURES[j]]), round(float(shap[i, j]), 3)] for j in
                                                  sorted(range(len(FEATURES)), key=lambda j: -abs(shap[i, j])) if abs(shap[i, j]) >= 0.01],
                                "rule": RULE_TEXT[gate[i]], "final": 1.0 if known else round(float(p_cal[i]), 3),
                                "what_if": [] if known else what_if(raw[i], h, float(p_cal[i])),
                                "links": sum(1 for k in FEATURES if k not in ("apex_match", "page_similarity", "name_similarity") and raw[i][k] == 1)
                                + (1 if raw[i]["page_similarity"] >= 0.5 else 0)},
                    "labelling_votes": {k: int(v) for k, v in lf_rows[i].items() if v != 0},
                    "evidence": [x.to_dict() for x in evid[i]]})
    model = {"type": "LogisticRegression on weak labels",
             "coefficients": {FEATURES[j]: round(float(clf.coef_[0][j]), 3) for j in range(len(FEATURES))},
             "labelling_function_weights": {lf_names[j]: round(float(lf_w[j]), 3) for j in range(len(lf_names))},
             "intercept": round(float(clf.intercept_[0]), 3),
             "feature_labels": {k: LABELS[k] for k in FEATURES},
             "calibrated": cal is not None}
    return {"hosts": out, "model": model}
