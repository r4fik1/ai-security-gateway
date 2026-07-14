"""Unit tests for SQLite metrics read/write."""

from __future__ import annotations

from app.core.database import (
    fetch_metrics_history,
    fetch_metrics_summary,
    insert_metric_sync,
)


def test_fetch_summary_core_fields(metrics_db) -> None:
    insert_metric_sync(
        timestamp_iso="2026-01-01T00:00:00+00:00",
        latency_ms=100.0,
        target_model="gpt-4o-mini",
        input_tokens=5,
        output_tokens=3,
        is_blocked=False,
        block_reason=None,
        token_cost=0.001,
        outcome="completed",
        dlp_masked_count=2,
        threat_on=True,
        dlp_on=True,
        latency_breakdown={"threat_l13_ms": 5.0, "llm_ms": 80.0, "post_llm_ms": 2.0},
        db_path=metrics_db,
    )
    insert_metric_sync(
        timestamp_iso="2026-01-01T00:01:00+00:00",
        latency_ms=20.0,
        target_model="gpt-4o",
        input_tokens=0,
        output_tokens=0,
        is_blocked=True,
        block_reason="heuristic_injection_pattern",
        token_cost=0.0,
        outcome="blocked_inbound",
        threat_on=True,
        latency_breakdown={"threat_l13_ms": 18.0},
        db_path=metrics_db,
    )

    summary = fetch_metrics_summary(db_path=metrics_db)
    assert summary["total_requests"] == 2
    assert summary["blocked_count"] == 1
    assert summary["intervention_count"] == 2
    assert summary["intervention_rate"] == 1.0
    assert summary["avg_latency_ms"] == 60.0
    assert len(summary["blocks_by_reason"]) == 1
    by_outcome = {r["outcome"]: r for r in summary["latency_by_outcome"]}
    assert by_outcome["completed"]["avg_latency_ms"] == 100.0
    assert by_outcome["blocked_inbound"]["avg_latency_ms"] == 20.0
    phases = {r["phase"]: r for r in summary["latency_by_phase"]}
    assert phases["threat_l13_ms"]["avg_latency_ms"] == 11.5
    assert phases["threat_l13_ms"]["count"] == 2
    assert phases["llm_ms"]["count"] == 1

    history = fetch_metrics_history(limit=10, db_path=metrics_db)
    assert history[0].get("outcome") == "blocked_inbound"
    assert history[0].get("threat_on") is True
