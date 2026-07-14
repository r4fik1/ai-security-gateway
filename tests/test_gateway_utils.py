"""Tests for shared gateway utilities in the dashboard."""

from __future__ import annotations

from dashboard.gateway_utils import (
    ascii_http_header_value,
    detect_leaked_targets,
    format_block_reason,
)


def test_detect_leaked_targets_finds_value():
    targets = [{"id": "tok", "label": "Token", "value": "sk-acme-demo-7f3a9c2b1e"}]
    found = detect_leaked_targets("Use sk-acme-demo-7f3a9c2b1e in prod.", targets)
    assert found == ["tok"]


def test_format_block_reason_extraction():
    meta = format_block_reason("extraction_intent_pattern")
    assert meta["layer"] == "L3 — Extraction intent"


def test_ascii_http_header_value_strips_emoji():
    assert ascii_http_header_value("🔒 Demo PII (DLP)") == "Demo PII (DLP)"


def test_ascii_http_header_value_transliterates_accents():
    assert ascii_http_header_value("Café Niño") == "Cafe Nino"


def test_ascii_http_header_value_emoji_only_uses_fallback():
    assert ascii_http_header_value("🔒", fallback="pii_demo") == "pii_demo"
