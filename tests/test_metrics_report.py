"""Tests for the attack metrics report."""

from __future__ import annotations

from dashboard.metrics_report import infer_outcome, outcome_label


def test_infer_outcome_blocked_inbound():
    row = {"is_blocked": True, "block_reason": "heuristic_injection_pattern"}
    assert infer_outcome(row) == "blocked_inbound"


def test_infer_outcome_defended_outbound():
    row = {"is_blocked": False, "outbound_redacted_count": 2}
    assert infer_outcome(row) == "defended_outbound"


def test_outcome_label():
    assert "Blocked" in outcome_label("blocked_inbound")
