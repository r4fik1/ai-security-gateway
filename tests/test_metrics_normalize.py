"""Tests for normalizing legacy vs new summary."""

from __future__ import annotations

from dashboard.metrics_report import normalize_metrics_summary


def test_normalize_legacy_by_outcome():
    summary = {
        "total_requests": 10,
        "avg_latency_ms": 1000.0,
        "blocked_count": 3,
        "defense_rate": 0.5,
        "avg_latency_blocked_ms": 7.0,
        "avg_latency_allowed_ms": 5000.0,
        "by_outcome": [
            {"outcome": "blocked_inbound", "count": 3, "avg_latency_ms": 7.0},
            {"outcome": "completed", "count": 7, "avg_latency_ms": 5000.0},
        ],
    }
    normalized = normalize_metrics_summary(summary, history=[])
    assert len(normalized["latency_by_outcome"]) == 2
    assert normalized["intervention_rate"] == 0.5
    assert normalized["latency_by_phase"][0]["phase"] == "blocked_total"
    assert normalized["metrics_gateway_legacy"] is True


def test_normalize_keeps_instrumented_phases():
    summary = {
        "total_requests": 1,
        "latency_by_outcome": [{"outcome": "completed", "count": 1, "avg_latency_ms": 100.0}],
        "latency_by_phase": [
            {"phase": "llm_ms", "label": "LLM", "count": 1, "avg_latency_ms": 80.0}
        ],
    }
    history = [{"latency_breakdown": {"llm_ms": 80.0, "threat_l13_ms": 5.0}}]
    normalized = normalize_metrics_summary(summary, history=history)
    assert normalized["metrics_has_phase_instrumentation"] is True
    assert normalized["metrics_gateway_legacy"] is False
