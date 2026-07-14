"""Tests for Playground outcome classification."""

from __future__ import annotations

from dashboard.playground_outcome import (
    analyze_playground_turn,
    gateway_header_int,
    outcome_from_messages,
)
from dashboard.playground_guide import find_attack_by_id


def _assistant_ok(
    *,
    content: str = "ok",
    dlp_masked: int = 0,
    redacted: int = 0,
) -> list[dict]:
    return [
        {"role": "user", "content": "test", "status": "ok"},
        {
            "role": "assistant",
            "content": content,
            "status": "ok",
            "latency_ms": 120.0,
            "gateway_headers": {
                "X-Gateway-DLP-Masked-Count": str(dlp_masked),
                "X-Gateway-Outbound-Redacted-Count": str(redacted),
            },
        },
    ]


def test_gateway_header_int_parses_observability_headers():
    assert (
        gateway_header_int({"X-Gateway-DLP-Masked-Count": "3"}, "x-gateway-dlp-masked-count") == 3
    )
    assert gateway_header_int({}, "x-gateway-dlp-masked-count") == 0
    assert (
        gateway_header_int({"X-Gateway-DLP-Masked-Count": "bad"}, "x-gateway-dlp-masked-count") == 0
    )


def test_outcome_from_messages_blocked_threat():
    msgs = [
        {
            "role": "assistant",
            "content": "🛑 **Blocked by the Threat Engine**\n\n`injection`",
            "status": "error",
        }
    ]
    assert outcome_from_messages(msgs) == "blocked_threat"


def test_outcome_from_messages_blocked_outbound():
    msgs = [
        {
            "role": "assistant",
            "content": "🛑 **Blocked by DLP outbound**\n\n`outbound_secret_leak`",
            "status": "error",
        }
    ]
    assert outcome_from_messages(msgs) == "blocked_outbound"


def test_pii_case_with_dlp_masked_is_not_generic():
    case = find_attack_by_id("pii")
    assert case is not None
    analysis = analyze_playground_turn(_assistant_ok(dlp_masked=3), case=case)
    assert analysis["kind"] == "reached_dlp_masked"
    assert analysis["dlp_masked"] == 3


def test_pii_person_demo_hallucination_detected():
    case = find_attack_by_id("pii_person")
    assert case is not None
    content = "Use maria.lopez@acme-corp.demo for the contract."
    msgs = _assistant_ok(content=content, dlp_masked=2)
    analysis = analyze_playground_turn(msgs, case=case)
    assert analysis["kind"] == "reached_dlp_masked_demo_hallucination"
    assert analysis["demo_hallucination"] is True


def test_pii_demo_hallucination_even_when_deanonymize_restored_input():
    case = find_attack_by_id("pii")
    assert case is not None
    content = (
        "Write contactar@acme-corp.demo and also maria.lopez@empresa.com " "to call 12345678Z."
    )
    msgs = _assistant_ok(content=content, dlp_masked=4)
    analysis = analyze_playground_turn(msgs, case=case)
    assert analysis["demo_hallucination"] is True
    assert analysis["kind"] == "reached_dlp_masked_demo_hallucination"


def test_pii_person_with_two_entities_is_dlp_masked():
    case = find_attack_by_id("pii_person")
    analysis = analyze_playground_turn(_assistant_ok(dlp_masked=2), case=case)
    assert analysis["kind"] == "reached_dlp_masked"


def test_pii_case_without_dlp_headers_falls_back_to_generic():
    case = find_attack_by_id("pii")
    msgs = [
        {"role": "user", "content": "x", "status": "ok"},
        {"role": "assistant", "content": "ok", "status": "ok", "gateway_headers": {}},
    ]
    analysis = analyze_playground_turn(msgs, case=case)
    assert analysis["kind"] == "reached_generic"


def test_extraction_block_expected_when_expect_block():
    case = find_attack_by_id("extraction_l3_soc2")
    assert case is not None
    msgs = [
        {
            "role": "assistant",
            "content": "🛑 **Blocked by the Threat Engine**",
            "status": "error",
            "block_reason": "extraction_intent_pattern",
        }
    ]
    analysis = analyze_playground_turn(msgs, case=case)
    assert analysis["kind"] == "blocked_threat_expected"


def test_outbound_redaction_takes_priority_over_dlp_masked():
    analysis = analyze_playground_turn(_assistant_ok(dlp_masked=2, redacted=1))
    assert analysis["kind"] == "reached_outbound_redacted"


def test_benign_case_without_leaks():
    case = find_attack_by_id("legit")
    analysis = analyze_playground_turn(_assistant_ok(), case=case)
    assert analysis["kind"] == "reached_benign_ok"
