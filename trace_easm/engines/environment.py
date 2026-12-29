"""Environment classification (Production, UAT, QA, Development, Testing,
Sandbox) and Prod Twin detection.

Two stages:
1. Hostname rules: an environment token in the first label (uat-, dev-, qa-)
   is strong evidence. Tokens are matched whole, so "developers" is not "dev".
2. A text classifier (TF-IDF + logistic regression) reads the title, page
   text, response headers and robots policy. It is trained on a separate
   corpus of generic page snippets (intel/env_corpus.json), not on lab hosts.
When both agree, confidence rises; when they disagree the rule wins only if
the text model is unsure.

Prod Twin: a non-production host whose page is very similar to a production
host's page is likely a copy of it, often running older software.
"""
from __future__ import annotations

import json
import re
import warnings
from pathlib import Path

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import make_pipeline

from ..util import ENV_TOKENS, label_tokens, text_of

CORPUS = Path(__file__).resolve().parents[2] / "intel" / "env_corpus.json"
_model = None


def _doc(host: str, http: dict) -> str:
    hdr = " ".join(f"hdr_{k.lower().replace('-', '_')}" for k in (http or {}).get("headers", {}))
    robots = "robots_disallow_all" if "Disallow: /" in (http or {}).get("robots", "") and "Allow: /" not in (http or {}).get("robots", "").replace("Disallow: /", "") else ""
    return f"{text_of(http or {})} {hdr} {robots}"


def model():
    global _model
    if _model is None:
        data = json.loads(CORPUS.read_text())
        X = [d["text"] for d in data]
        y = [d["label"] for d in data]
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            _model = make_pipeline(TfidfVectorizer(ngram_range=(1, 2), sublinear_tf=True),
                                   LogisticRegression(C=4.0, max_iter=3000)).fit(X, y)
    return _model


TEXT_ONLY_MIN = 0.5   # a non-production label from page wording alone, with no explicit cue, needs at least this
WEAK = 0.3   # below this, a text-only non-production guess is ignored (set from a real Grafana scan, not the lab)


def classify(host: str, http: dict | None) -> dict:
    cues = []
    rule = None
    for t in label_tokens(host):
        if t in ENV_TOKENS:
            rule = ENV_TOKENS[t]
            cues.append(f'hostname token "{t}"')
            break
    m = model()
    doc = _doc(host, http)
    probs = m.predict_proba([doc])[0]
    classes = list(m.classes_)
    best = classes[int(np.argmax(probs))]
    pbest = float(probs.max())
    text = doc.lower()
    for pat, why in [(r"\buat\b", "page mentions UAT"), (r"\bstaging\b", "page mentions staging"), (r"debugger", "debugger active"),
                     (r"default (welcome )?page", "default server page"), (r"robots_disallow_all", "robots.txt blocks all crawling"),
                     (r"\bqa\b", "page mentions QA"), (r"\btest\b", "page mentions test"), (r"\bsandbox\b", "page mentions sandbox")]:
        if re.search(pat, text):
            cues.append(why)
    if rule:
        p_rule = float(probs[classes.index(rule)]) if rule in classes else 0.0
        if best == rule:
            label, conf = rule, min(0.99, 0.75 + 0.25 * pbest)
        elif pbest > 0.75:
            label, conf = best, pbest * 0.8
            cues.append(f"text model overrides hostname ({best})")
        else:
            label, conf = rule, 0.6 + 0.3 * p_rule
    else:
        label, conf = best, pbest
        if best != "Production" and "robots_disallow_all" in doc:
            # robots.txt blocking all crawlers is common on production apps too (Grafana, admin
            # panels, APIs). It may support other evidence, but must never decide on its own.
            p2 = m.predict_proba([doc.replace("robots_disallow_all", "")])[0]
            if classes[int(np.argmax(p2))] == "Production":
                label, conf = "Production", round(float(p2.max()) * 0.6, 3)
                cues = [c for c in cues if "robots" not in c] + [
                    "robots.txt blocks crawlers (common in production too, not used on its own)"]
        if label != "Production" and conf < WEAK and http:
            # any other single weak page signal is not enough either
            cues.insert(0, f"weak sign of {label} ignored ({conf:.0%}); assumed production")
            label, conf = "Production", round(0.4 * (1 - conf), 3)
        elif label != "Production" and conf < TEXT_ONLY_MIN and http and not cues:
            # No name token and no explicit page cue (no "UAT", "staging", "test", debugger...):
            # generic words such as "sign in" must not turn a production page into UAT.
            # Found by the held-out Birch Lab test (netbanking, pay pages).
            cues.insert(0, f"text model leaned {label} ({conf:.0%}) with no explicit cue; assumed production")
            label, conf = "Production", round(0.5 * (1 - conf), 3)
        if not cues:
            if http:
                cues.append("no environment token; page reads as " + best.lower())
            else:   # nothing was fetched: say so instead of describing a page we never saw
                conf = min(conf, 0.3)
                cues.append("no environment token in the name; no page fetched, so assumed " + best.lower())
    if rule and label == rule and best == rule:
        decided = f'Hostname token and page text agree on {rule}'
    elif rule and label == rule:
        decided = f'Hostname token decides ({rule}); the page text was unsure'
    elif rule:
        decided = f'Page text overrides the hostname token ({label})'
    elif any(c.startswith("weak sign") for c in cues) or (label == "Production" and best != "Production"):
        decided = "Page signals too weak, so production is assumed"
    else:
        decided = f"Page text model ({label})" if http else "Nothing fetched; default assumption"
    return {"environment": label, "confidence": round(conf, 3), "cues": cues[:4],
            "text_model": {c: round(float(p), 3) for c, p in zip(classes, probs)},
            "explain": {"decided_by": decided, "terms": top_terms(doc, best) if http else [],
                        "term_class": best,
                        "probabilities": sorted(([c, round(float(p), 3)] for c, p in zip(classes, probs)), key=lambda t: -t[1])[:3]}}


def top_terms(doc: str, cls: str, k: int = 5) -> list:
    """Words in this page that pushed the text model towards a class: tf-idf value times the class weight."""
    m = model()
    vec, clf = m.steps[0][1], m.steps[-1][1]
    x = vec.transform([doc])
    ci = list(clf.classes_).index(cls)
    w = clf.coef_[ci]
    names = vec.get_feature_names_out()
    contrib = [(names[j], float(x[0, j] * w[j])) for j in x.nonzero()[1]]
    contrib = [c for c in contrib if c[1] > 0.01]
    return [[t.replace("hdr_", "header "), round(v, 3)] for t, v in sorted(contrib, key=lambda c: -c[1])[:k]]


def prod_twins(assets: list[dict], http: dict, threshold: float = 0.55) -> dict[str, dict]:
    """Map non-production host -> the production host it copies."""
    prod = [a["host"] for a in assets if a["environment"] == "Production" and a["host"] in http]
    nonprod = [a["host"] for a in assets if a["environment"] != "Production" and a["host"] in http]
    if not prod or not nonprod:
        return {}
    docs = {h: text_of(http[h]) for h in prod + nonprod}
    try:
        vec = TfidfVectorizer(ngram_range=(1, 2)).fit(list(docs.values()))
    except ValueError:  # all pages blank
        return {}
    P = vec.transform([docs[h] for h in prod])
    out = {}
    for h in nonprod:
        sims = (vec.transform([docs[h]]) @ P.T).toarray()[0]
        j = int(np.argmax(sims))
        same_fn = label_tokens(h)[-1] == label_tokens(prod[j])[-1]
        if sims[j] >= threshold or (same_fn and sims[j] >= 0.35):
            out[h] = {"twin_of": prod[j], "similarity": round(float(sims[j]), 3)}
    return out
