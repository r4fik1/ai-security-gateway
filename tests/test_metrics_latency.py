"""Tests for the latency breakdown by outcome and by phase."""

from __future__ import annotations

from app.core.latency import aggregate_latency_by_phase, format_breakdown_short
from dashboard.metrics_report import sort_latency_by_outcome


def test_sort_latency_by_outcome_follows_teaching_order():
    rows = [
        {"outcome": "completed", "avg_latency_ms": 3000},
        {"outcome": "blocked_inbound", "avg_latency_ms": 5},
        {"outcome": "defended_dlp", "avg_latency_ms": 2500},
    ]
    ordered = sort_latency_by_outcome(rows)
    assert [r["outcome"] for r in ordered] == [
        "blocked_inbound",
        "defended_dlp",
        "completed",
    ]


def test_aggregate_latency_by_phase_averages_per_key():
    rows = [
        {
            "latency_breakdown": {
                "threat_l13_ms": 10.0,
                "llm_ms": 2000.0,
            }
        },
        {
            "latency_breakdown": {
                "threat_l13_ms": 20.0,
                "llm_ms": 3000.0,
                "post_llm_ms": 5.0,
            }
        },
    ]
    phases = {r["phase"]: r for r in aggregate_latency_by_phase(rows)}
    assert phases["threat_l13_ms"]["avg_latency_ms"] == 15.0
    assert phases["threat_l13_ms"]["count"] == 2
    assert phases["llm_ms"]["avg_latency_ms"] == 2500.0
    assert phases["post_llm_ms"]["count"] == 1


def test_format_breakdown_short():
    text = format_breakdown_short({"threat_l13_ms": 4.2, "llm_ms": 3200.0, "post_llm_ms": 12.0})
    assert "Threat L1–L3 4" in text
    assert "LLM 3200" in text
