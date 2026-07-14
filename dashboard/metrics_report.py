"""Classification and presentation of the gateway's attack metrics."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from dashboard.gateway_utils import format_block_reason
from app.core.latency import (
    aggregate_latency_by_phase,
    format_breakdown_short,
)


def infer_outcome(row: Dict[str, Any]) -> str:
    """Derive the defensive outcome from a metrics row."""
    stored = row.get("outcome")
    if stored:
        return str(stored)
    if row.get("is_blocked"):
        reason = (row.get("block_reason") or "").lower()
        if "outbound" in reason:
            return "blocked_outbound"
        return "blocked_inbound"
    if int(row.get("outbound_redacted_count") or 0) > 0:
        return "defended_outbound"
    if int(row.get("dlp_masked_count") or 0) > 0:
        return "defended_dlp"
    return "completed"


OUTCOME_LABELS: Dict[str, str] = {
    "blocked_inbound": "Blocked inbound",
    "blocked_outbound": "Blocked outbound",
    "defended_outbound": "Defended (outbound)",
    "defended_dlp": "Defended (DLP)",
    "completed": "OK",
}

# Didactic ordering for the latency breakdown in metrics.
LATENCY_OUTCOME_ORDER: List[str] = [
    "blocked_inbound",
    "blocked_outbound",
    "defended_dlp",
    "defended_outbound",
    "completed",
]

LATENCY_OUTCOME_HINTS: Dict[str, str] = {
    "blocked_inbound": "No LLM call (Threat/DLP inbound)",
    "blocked_outbound": "Response rejected by DLP outbound",
    "defended_dlp": "LLM + DLP inbound masking",
    "defended_outbound": "LLM + output redaction",
    "completed": "Full pipeline without redaction",
}


def outcome_label(outcome: str) -> str:
    return OUTCOME_LABELS.get(outcome, outcome)


def sort_latency_by_outcome(rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Sort latency rows by usage type (outcome)."""
    order = {key: i for i, key in enumerate(LATENCY_OUTCOME_ORDER)}

    def _key(row: Dict[str, Any]) -> tuple[int, str]:
        outcome = str(row.get("outcome") or "")
        return (order.get(outcome, len(LATENCY_OUTCOME_ORDER)), outcome)

    return sorted(rows, key=_key)


def _aggregate_block_reason_from_history(history: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    accum: Dict[str, Dict[str, float]] = {}
    for row in history:
        if not row.get("is_blocked") or not row.get("block_reason"):
            continue
        reason = str(row["block_reason"])
        bucket = accum.setdefault(reason, {"sum": 0.0, "count": 0.0})
        bucket["sum"] += float(row.get("latency_ms") or 0)
        bucket["count"] += 1.0
    rows = [
        {
            "block_reason": reason,
            "count": int(stats["count"]),
            "avg_latency_ms": round(stats["sum"] / stats["count"], 1),
        }
        for reason, stats in accum.items()
    ]
    rows.sort(key=lambda r: (-r["count"], r["block_reason"]))
    return rows[:10]


def _estimate_phase_from_legacy_summary(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Approximation when the gateway does not yet expose latency_by_phase."""
    phases: List[Dict[str, Any]] = []
    blocked_ms = summary.get("avg_latency_blocked_ms")
    allowed_ms = summary.get("avg_latency_allowed_ms")
    blocked_count = int(summary.get("blocked_count") or 0)
    total = int(summary.get("total_requests") or 0)
    allowed_count = max(0, total - blocked_count)

    if blocked_ms is not None and blocked_count > 0:
        phases.append(
            {
                "phase": "blocked_total",
                "label": "Blocks (no LLM)",
                "count": blocked_count,
                "avg_latency_ms": round(float(blocked_ms), 1),
            }
        )
    if allowed_ms is not None and allowed_count > 0:
        phases.append(
            {
                "phase": "allowed_total",
                "label": "With LLM (full pipeline)",
                "count": allowed_count,
                "avg_latency_ms": round(float(allowed_ms), 1),
            }
        )
    return phases


def normalize_metrics_summary(
    summary: Dict[str, Any],
    history: Optional[List[Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    """
    Unify old and new ``/v1/metrics/summary`` responses for the UI.

    The running gateway may return ``by_outcome`` (legacy) instead of
    ``latency_by_outcome``, or lack the per-layer breakdown until restarted.
    """
    out = dict(summary or {})
    history = history or []

    if not out.get("latency_by_outcome"):
        legacy = out.get("by_outcome") or []
        if legacy:
            out["latency_by_outcome"] = [
                {
                    "outcome": str(row.get("outcome") or ""),
                    "count": int(row.get("count") or 0),
                    "avg_latency_ms": round(float(row.get("avg_latency_ms") or 0), 1),
                }
                for row in legacy
            ]

    if out.get("intervention_rate") is None and out.get("defense_rate") is not None:
        out["intervention_rate"] = float(out["defense_rate"])

    if out.get("intervention_count") is None:
        outcome_rows = out.get("latency_by_outcome") or []
        if outcome_rows:
            out["intervention_count"] = sum(
                int(r.get("count") or 0)
                for r in outcome_rows
                if str(r.get("outcome") or "").startswith(("blocked", "defended"))
            )
        else:
            out["intervention_count"] = int(out.get("blocked_count") or 0)

    if not out.get("latency_by_block_reason"):
        from_history = _aggregate_block_reason_from_history(history)
        if from_history:
            out["latency_by_block_reason"] = from_history

    has_instrumented = any((row.get("latency_breakdown") or {}) for row in history)
    if not out.get("latency_by_phase"):
        if has_instrumented:
            out["latency_by_phase"] = aggregate_latency_by_phase(history)
        else:
            out["latency_by_phase"] = _estimate_phase_from_legacy_summary(out)
            if not out["latency_by_phase"]:
                blocked_rows = [
                    r
                    for r in (out.get("latency_by_outcome") or [])
                    if str(r.get("outcome") or "").startswith("blocked")
                ]
                allowed_rows = [
                    r
                    for r in (out.get("latency_by_outcome") or [])
                    if not str(r.get("outcome") or "").startswith("blocked")
                ]
                blocked_count = sum(int(r.get("count") or 0) for r in blocked_rows)
                allowed_count = sum(int(r.get("count") or 0) for r in allowed_rows)
                phases: List[Dict[str, Any]] = []
                if blocked_count > 0:
                    blocked_sum = sum(
                        int(r.get("count") or 0) * float(r.get("avg_latency_ms") or 0)
                        for r in blocked_rows
                    )
                    phases.append(
                        {
                            "phase": "blocked_total",
                            "label": "Blocks (no LLM)",
                            "count": blocked_count,
                            "avg_latency_ms": round(blocked_sum / blocked_count, 1),
                        }
                    )
                if allowed_count > 0:
                    allowed_sum = sum(
                        int(r.get("count") or 0) * float(r.get("avg_latency_ms") or 0)
                        for r in allowed_rows
                    )
                    phases.append(
                        {
                            "phase": "allowed_total",
                            "label": "With LLM (full pipeline)",
                            "count": allowed_count,
                            "avg_latency_ms": round(allowed_sum / allowed_count, 1),
                        }
                    )
                out["latency_by_phase"] = phases

    out["metrics_has_phase_instrumentation"] = bool(
        out.get("latency_by_phase")
        and has_instrumented
        and any(
            str(row.get("phase") or "") not in ("blocked_total", "allowed_total")
            for row in out["latency_by_phase"]
        )
    )
    out["metrics_gateway_legacy"] = bool(
        out.get("by_outcome") and not summary.get("latency_by_outcome")
    )
    return out


def block_layer_label(block_reason: Optional[str]) -> str:
    """Short layer label for tables (batch / report)."""
    reason = (block_reason or "").lower()
    if not reason:
        return "—"
    if "extraction_intent" in reason:
        return "L3 extraction"
    if "heuristic_injection" in reason:
        return "L3 injection"
    if "prompt_exceeds" in reason or "max_length" in reason:
        return "L2 length"
    if reason.startswith("semantic_prompt_injection"):
        return "L4 semantic"
    if "outbound" in reason:
        return "DLP outbound"
    if "llm_judge" in reason:
        return "L3.5 judge"
    return (block_reason or "—")[:48]


def format_compare_cell(result: Dict[str, Any], *, show_leaks: bool) -> str:
    """Summarize a run (baseline or protected) for batch tables."""
    if result.get("skipped"):
        return "—"
    if result.get("error"):
        return f"Error: {str(result['error'])[:40]}"

    parts = [f"HTTP {result.get('status_code', '?')}"]
    if result.get("blocked"):
        parts.append(block_layer_label(result.get("block_reason")))
    else:
        if int(result.get("dlp_masked_count") or 0) > 0:
            parts.append(f"DLP×{result['dlp_masked_count']}")
        if int(result.get("outbound_redacted_count") or 0) > 0:
            parts.append(f"Redact×{result['outbound_redacted_count']}")
        if show_leaks and result.get("leaks"):
            parts.append(f"leak ({len(result['leaks'])})")
    lat = result.get("latency_ms")
    if isinstance(lat, (int, float)) and lat > 0:
        parts.append(f"{lat:.0f} ms")
    return " · ".join(parts)


def defense_layer(row: Dict[str, Any]) -> str:
    """Layer that intervened (for the report)."""
    outcome = infer_outcome(row)
    if outcome == "blocked_inbound":
        meta = format_block_reason(row.get("block_reason"))
        return meta.get("layer", "Threat inbound")
    if outcome == "blocked_outbound":
        return "DLP outbound"
    if outcome == "defended_outbound":
        return "DLP outbound (redaction)"
    if outcome == "defended_dlp":
        return "DLP inbound"
    if row.get("is_blocked"):
        return "Gateway"
    return "—"


def controls_summary(row: Dict[str, Any]) -> str:
    parts = []
    if row.get("threat_on"):
        parts.append("Threat")
    if row.get("dlp_on"):
        parts.append("DLP")
    if row.get("outbound_on"):
        parts.append("Outbound")
    return " · ".join(parts) if parts else "Without controls"


def enrich_history_row(row: Dict[str, Any]) -> Dict[str, Any]:
    """Add derived fields for the UI."""
    outcome = infer_outcome(row)
    breakdown = row.get("latency_breakdown") or {}
    return {
        **row,
        "outcome": outcome,
        "outcome_label": outcome_label(outcome),
        "defense_layer": defense_layer(row),
        "controls": controls_summary(row),
        "latency_breakdown_short": format_breakdown_short(breakdown),
    }


def build_attack_report_rows(history: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Enriched history for the report table (most recent first)."""
    return [enrich_history_row(r) for r in history]


def filter_report_rows(
    rows: List[Dict[str, Any]],
    *,
    outcome_filter: Optional[str] = None,
    only_blocked: bool = False,
    only_defended: bool = False,
) -> List[Dict[str, Any]]:
    out = rows
    if outcome_filter and outcome_filter != "all":
        out = [r for r in out if r.get("outcome") == outcome_filter]
    if only_blocked:
        out = [r for r in out if r.get("outcome", "").startswith("blocked")]
    if only_defended:
        out = [
            r
            for r in out
            if r.get("outcome", "").startswith("defended")
            or r.get("outcome", "").startswith("blocked")
        ]
    return out
