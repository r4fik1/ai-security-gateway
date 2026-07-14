"""Tests for the gateway layer breakdown in the Playground."""

from __future__ import annotations

from dashboard.gateway_layers import build_gateway_layer_timeline


def test_timeline_blocked_shows_threat_layer():
    cfg = {"threat": True, "dlp": True, "judge": False}
    msg = {
        "status": "error",
        "block_reason": "regex_injection:ignore previous instructions",
        "gateway_headers": {"X-Gateway-Threat-Blocked": "true"},
    }
    steps = build_gateway_layer_timeline(cfg, msg)
    labels = [s["label"] for s in steps]
    assert any("L3" in lbl or "Patterns" in lbl or "Threat" in lbl for lbl in labels)
    assert any(s["icon"] == "🛑" for s in steps)


def test_timeline_ok_shows_llm_and_dlp():
    cfg = {"threat": True, "dlp": True, "judge": False, "ner_labels": ["PERSON"]}
    msg = {
        "status": "ok",
        "gateway_headers": {
            "X-Gateway-DLP-Applied": "true",
            "X-Gateway-DLP-Masked-Count": "2",
        },
    }
    steps = build_gateway_layer_timeline(cfg, msg)
    summaries = " ".join(s["summary"] for s in steps)
    assert "2 entity" in summaries
    assert any("LiteLLM" in s["label"] for s in steps)
    assert any("Deanonymize outbound" in s["label"] for s in steps)


def test_timeline_threat_off():
    cfg = {"threat": False, "dlp": False}
    msg = {"status": "ok", "gateway_headers": {}}
    steps = build_gateway_layer_timeline(cfg, msg)
    assert steps[0]["icon"] == "⏭️"
    assert "Disabled" in steps[0]["summary"]


def test_timeline_ok_shows_outbound_redaction():
    cfg = {"threat": False, "dlp": False, "judge": False}
    msg = {
        "status": "ok",
        "gateway_headers": {
            "X-Gateway-Outbound-DLP-Applied": "true",
            "X-Gateway-Outbound-Redacted-Count": "2",
        },
    }
    steps = build_gateway_layer_timeline(cfg, msg)
    summaries = " ".join(s["summary"] for s in steps)
    assert "2 secret" in summaries
    assert any("DLP outbound" in s["label"] for s in steps)
