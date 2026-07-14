"""Utilities for breaking down latency by pipeline phase."""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List, Optional

# Keys persisted in gateway_metrics.latency_breakdown (JSON).
LATENCY_PHASE_ORDER: tuple[str, ...] = (
    "threat_l13_ms",
    "dlp_inbound_ms",
    "threat_l4_judge_ms",
    "inbound_parallel_ms",
    "llm_ms",
    "post_llm_ms",
)

LATENCY_PHASE_LABELS: Dict[str, str] = {
    "threat_l13_ms": "Threat L1–L3",
    "dlp_inbound_ms": "DLP inbound",
    "threat_l4_judge_ms": "Threat L4 / judge",
    "inbound_parallel_ms": "Inbound (parallel clock)",
    "llm_ms": "LLM",
    "post_llm_ms": "Post-LLM (deanonymize + outbound)",
}

LATENCY_PHASE_HINTS: Dict[str, str] = {
    "threat_l13_ms": "L1–L3 heuristics before the LLM",
    "dlp_inbound_ms": "NER / PII masking",
    "threat_l4_judge_ms": "L4 classifier and L3.5 judge",
    "inbound_parallel_ms": "Wall-clock time when DLP and L4/judge run in parallel",
    "llm_ms": "LLM provider (LiteLLM)",
    "post_llm_ms": "Deanonymize and DLP outbound",
}


def elapsed_ms_since(t0: float) -> float:
    """Rounded milliseconds since ``time.perf_counter()``."""
    return round((time.perf_counter() - t0) * 1000.0, 1)


def normalize_breakdown(raw: Optional[Dict[str, Any]]) -> Dict[str, float]:
    """Filter and round a latency breakdown."""
    if not raw:
        return {}
    out: Dict[str, float] = {}
    for key, value in raw.items():
        if value is None:
            continue
        try:
            ms = round(float(value), 1)
        except (TypeError, ValueError):
            continue
        if ms >= 0:
            out[str(key)] = ms
    return out


def breakdown_to_json(raw: Optional[Dict[str, Any]]) -> Optional[str]:
    normalized = normalize_breakdown(raw)
    if not normalized:
        return None
    return json.dumps(normalized, separators=(",", ":"), sort_keys=True)


def breakdown_from_json(raw: Optional[str]) -> Dict[str, float]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return {}
    if not isinstance(data, dict):
        return {}
    return normalize_breakdown(data)


def aggregate_latency_by_phase(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Average each phase across the requests that recorded it."""
    accum: Dict[str, Dict[str, float]] = {}
    for row in rows:
        bd = row.get("latency_breakdown")
        if isinstance(bd, str):
            bd = breakdown_from_json(bd)
        elif isinstance(bd, dict):
            bd = normalize_breakdown(bd)
        else:
            continue
        for phase, ms in bd.items():
            bucket = accum.setdefault(phase, {"sum": 0.0, "count": 0.0})
            bucket["sum"] += ms
            bucket["count"] += 1.0

    order = {phase: idx for idx, phase in enumerate(LATENCY_PHASE_ORDER)}
    result: List[Dict[str, Any]] = []
    for phase, stats in accum.items():
        count = int(stats["count"])
        if count <= 0:
            continue
        result.append(
            {
                "phase": phase,
                "label": LATENCY_PHASE_LABELS.get(phase, phase),
                "count": count,
                "avg_latency_ms": round(stats["sum"] / count, 1),
            }
        )
    result.sort(
        key=lambda r: (order.get(str(r["phase"]), len(LATENCY_PHASE_ORDER)), str(r["phase"]))
    )
    return result


def format_breakdown_short(raw: Optional[Dict[str, Any]], *, max_parts: int = 4) -> str:
    """Compact summary for tables (e.g. "Threat 5 · LLM 3200 ms")."""
    bd = normalize_breakdown(raw if isinstance(raw, dict) else breakdown_from_json(str(raw or "")))
    if not bd:
        return "—"
    parts: List[str] = []
    for phase in LATENCY_PHASE_ORDER:
        if phase not in bd:
            continue
        label = LATENCY_PHASE_LABELS.get(phase, phase).split("(")[0].strip()
        parts.append(f"{label} {bd[phase]:.0f}")
        if len(parts) >= max_parts:
            break
    return " · ".join(parts)
