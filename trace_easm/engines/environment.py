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
        if not cues:
            cues.append("no environment token; page reads as " + best.lower())
    return {"environment": label, "confidence": round(conf, 3), "cues": cues[:4],
            "text_model": {c: round(float(p), 3) for c, p in zip(classes, probs)}}


def prod_twins(assets: list[dict], http: dict, threshold: float = 0.55) -> dict[str, dict]:
    """Map non-production host -> the production host it copies."""
    prod = [a["host"] for a in assets if a["environment"] == "Production" and a["host"] in http]
    nonprod = [a["host"] for a in assets if a["environment"] != "Production" and a["host"] in http]
    if not prod or not nonprod:
        return {}
    docs = {h: text_of(http[h]) for h in prod + nonprod}
    vec = TfidfVectorizer(ngram_range=(1, 2)).fit(list(docs.values()))
    P = vec.transform([docs[h] for h in prod])
    out = {}
    for h in nonprod:
        sims = (vec.transform([docs[h]]) @ P.T).toarray()[0]
        j = int(np.argmax(sims))
        same_fn = label_tokens(h)[-1] == label_tokens(prod[j])[-1]
        if sims[j] >= threshold or (same_fn and sims[j] >= 0.35):
            out[h] = {"twin_of": prod[j], "similarity": round(float(sims[j]), 3)}
    return out
