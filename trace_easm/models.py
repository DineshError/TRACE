"""The evidence envelope that every TRACE finding carries."""
from __future__ import annotations

from dataclasses import dataclass, field, asdict
from typing import Any


@dataclass
class Evidence:
    source: str          # e.g. "certificate_transparency", "http_header"
    raw: str             # the exact observed excerpt
    observed_at: str     # ISO timestamp of the scan that saw it

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Finding:
    kind: str                       # asset, api, technology, cve, third_party, edge, ...
    key: str                        # stable identifier within a scan
    value: dict[str, Any]
    confidence: float               # calibrated where a model produced it
    status: str = "observed"        # observed | inferred
    evidence: list[Evidence] = field(default_factory=list)
    explanation: str = ""

    def to_dict(self) -> dict:
        d = asdict(self)
        d["confidence"] = round(float(self.confidence), 4)
        return d


def ev(source: str, raw: str, at: str) -> Evidence:
    return Evidence(source=source, raw=str(raw)[:500], observed_at=at)
