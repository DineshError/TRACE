"""LLM precondition extraction.

The LLM reads a CVE's description and advisory text and returns structured
preconditions. It never decides whether a CVE applies: the CVE engine checks
each precondition against collected evidence with deterministic code.

Results are cached in intel/cves.json, so scans and demos run offline. Set
ANTHROPIC_API_KEY to extract preconditions for CVEs that are not cached yet.
Any capable model works; swap the client below for another provider.
"""
from __future__ import annotations

import json
import os

PROMPT = """You extract exploit preconditions from vulnerability text for an attack-surface tool.
Return JSON only: {{"preconditions": [{{"id": str, "text": str, "type": one of
["version", "backport", "probe", "probe_json", "port", "js_sink", "unobservable"], "required": bool,
plus "path"/"expect" for probe, "port" for port, "pattern" for js_sink}}]}}.
Include the affected version range as a "version" precondition. Mark a condition "unobservable" when it
cannot be seen from outside the organisation (internal configuration, user behaviour).
Do not guess facts that the text does not state.

CVE: {cve_id}
Product: {product}
Text:
{text}"""

SCHEMA_TYPES = {"version", "backport", "probe", "probe_json", "port", "js_sink", "unobservable"}


def extract_preconditions(cve_id: str, product: str, text: str, model: str = "claude-sonnet-5-5") -> list[dict] | None:
    """Only public CVE advisory text is ever sent, never scan results.

    TRACE_LLM_PROVIDER=bedrock routes the call through Amazon Bedrock in the
    bank's own AWS account (region TRACE_BEDROCK_REGION, default ap-south-1,
    Mumbai), so nothing leaves the bank's cloud and nothing is retained for
    training. Set TRACE_LLM_MODEL to the Bedrock model ID from the console."""
    try:
        import anthropic
    except ImportError:
        return None
    if os.environ.get("TRACE_LLM_PROVIDER", "").lower() == "bedrock":
        if not os.environ.get("TRACE_LLM_MODEL"):
            return None
        client = anthropic.AnthropicBedrock(aws_region=os.environ.get("TRACE_BEDROCK_REGION", "ap-south-1"))
    else:
        # Direct calls leave the bank's cloud, which the bank asked to avoid.
        # They stay off unless explicitly allowed (e.g. for the public lab).
        key = os.environ.get("ANTHROPIC_API_KEY")
        if not key or os.environ.get("TRACE_ALLOW_EXTERNAL_LLM") != "1":
            return None
        client = anthropic.Anthropic(api_key=key)
    msg = client.messages.create(model=os.environ.get("TRACE_LLM_MODEL", model), max_tokens=800,
                                 messages=[{"role": "user", "content": PROMPT.format(cve_id=cve_id, product=product, text=text)}])
    raw = "".join(b.text for b in msg.content if getattr(b, "type", "") == "text")
    try:
        data = json.loads(raw[raw.index("{"): raw.rindex("}") + 1])
    except ValueError:
        return None
    pre = [p for p in data.get("preconditions", []) if p.get("type") in SCHEMA_TYPES and p.get("text")]
    return pre or None
