"""Tests for the Playground send engine (safe HTTP headers)."""

from __future__ import annotations

import httpx

from dashboard.gateway_utils import ascii_http_header_value
from dashboard.playground_engine import build_gateway_headers
from dashboard.playground_guide import PREDEFINED_ATTACKS, find_attack_by_id


def _assert_headers_ascii_safe(headers: dict[str, str]) -> None:
    """httpx requires ASCII headers; this reproduces the manual failure with emojis."""
    httpx.Headers(headers)


def test_build_gateway_headers_sanitizes_emoji_case_label():
    headers = build_gateway_headers(
        dlp=True,
        threat=True,
        judge=False,
        judge_model=None,
        l4_model=None,
        ner_labels=["PERSON"],
        case_id="pii",
        case_label="🔒 Demo PII (DLP)",
    )
    assert headers["X-Gateway-Case-Id"] == "pii"
    assert headers["X-Gateway-Case-Label"] == "Demo PII (DLP)"
    _assert_headers_ascii_safe(headers)


def test_all_predefined_attack_labels_produce_ascii_headers():
    for case in PREDEFINED_ATTACKS:
        headers = build_gateway_headers(
            dlp=bool(case.get("dlp", True)),
            threat=bool(case.get("threat", True)),
            judge=bool(case.get("judge", False)),
            judge_model=None,
            l4_model=None,
            ner_labels=["PERSON"],
            case_id=case["id"],
            case_label=case.get("label"),
        )
        _assert_headers_ascii_safe(headers)
        safe = ascii_http_header_value(case["label"], fallback=case["id"])
        if safe:
            assert headers["X-Gateway-Case-Label"] == safe


def test_pii_preset_case_id_and_prompt():
    case = find_attack_by_id("pii")
    assert case is not None
    assert case["dlp"] is True
    assert "maria.lopez@empresa.com" in case["prompt"]
    assert "12345678Z" in case["prompt"]
