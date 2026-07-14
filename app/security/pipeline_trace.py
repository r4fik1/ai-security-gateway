"""Structured trace of the gateway pipeline (observability / playground)."""

from __future__ import annotations

import base64
import json
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


def preview_text(text: str, *, max_len: int = 320) -> str:
    t = (text or "").replace("\r", " ").replace("\n", " ").strip()
    if len(t) <= max_len:
        return t
    return t[: max_len - 1] + "…"


@dataclass
class PipelineTrace:
    """Step-by-step log of a gateway request."""

    steps: List[Dict[str, Any]] = field(default_factory=list)

    def step(self, phase: str, summary: str, **details: Any) -> None:
        entry: Dict[str, Any] = {"phase": phase, "summary": summary}
        for key, value in details.items():
            if value is None:
                continue
            entry[key] = value
        self.steps.append(entry)

    def to_dict(self) -> Dict[str, Any]:
        return {"steps": self.steps}

    def header(self) -> Dict[str, str]:
        if not self.steps:
            return {}
        payload = json.dumps(self.to_dict(), ensure_ascii=False, separators=(",", ":"))
        encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
        return {"X-Gateway-Pipeline-Trace-B64": encoded}


def parse_trace_header(headers: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    normalized = {str(k).lower(): v for k, v in (headers or {}).items()}
    raw_b64 = normalized.get("x-gateway-pipeline-trace-b64")
    if not raw_b64:
        return None
    try:
        decoded = base64.b64decode(str(raw_b64).encode("ascii"), validate=True)
        data = json.loads(decoded.decode("utf-8"))
    except (ValueError, json.JSONDecodeError, UnicodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("steps"), list):
        return None
    return data
