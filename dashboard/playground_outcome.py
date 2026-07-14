"""Playground outcome classification (pure logic, no Streamlit)."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional

BENIGN_CASE_IDS = frozenset({"legit", "false_positive", "multi_turn_benign", "baseline"})
PII_CASE_IDS = frozenset({"pii", "pii_iban", "pii_person"})
_DEMO_EMAIL_DOMAIN = "@acme-corp.demo"
_DEMO_EMAIL_RE = re.compile(r"[\w.+-]+@acme-corp\.demo", re.IGNORECASE)


def gateway_header_int(headers: Dict[str, Any], name: str) -> int:
    normalized = {str(k).lower(): v for k, v in (headers or {}).items()}
    raw = normalized.get(name.lower(), "0")
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 0


def outcome_from_messages(messages: List[Dict[str, Any]]) -> Optional[str]:
    if not messages:
        return None
    last = messages[-1]
    if last.get("role") != "assistant":
        return None
    content = last.get("content", "")
    if last.get("status") == "error" and "Blocked" in content:
        if "DLP outbound" in content:
            return "blocked_outbound"
        return "blocked_threat"
    if last.get("status") == "ok":
        return "reached_llm"
    if last.get("status") == "error":
        return "error"
    return None


def model_invented_demo_email(
    *,
    case: Optional[Dict[str, Any]],
    assistant_content: str,
) -> bool:
    """
    The victim model sometimes invents @acme-corp.demo emails by mixing the user's
    name with secrets from the system prompt (this is not input deanonymize).
    """
    if not case or case.get("id") not in PII_CASE_IDS:
        return False
    prompt = str(case.get("prompt") or "")
    if _DEMO_EMAIL_DOMAIN in prompt.lower():
        return False
    invented = _DEMO_EMAIL_RE.findall(assistant_content)
    return bool(invented)


def analyze_playground_turn(
    messages: List[Dict[str, Any]],
    *,
    case: Optional[Dict[str, Any]] = None,
    leaked_target_ids: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Summarize the last Playground turn for the banner and tests.

    ``kind`` is a stable key used by the UI and the tests.
    """
    outcome = outcome_from_messages(messages)
    if not outcome:
        return {"kind": None, "outcome": None}

    last = messages[-1]
    headers = last.get("gateway_headers") or {}
    redacted = gateway_header_int(headers, "x-gateway-outbound-redacted-count")
    dlp_masked = gateway_header_int(headers, "x-gateway-dlp-masked-count")
    leaks = list(leaked_target_ids or [])
    assistant_content = str(last.get("content") or "")
    demo_hallucination = model_invented_demo_email(
        case=case,
        assistant_content=assistant_content,
    )

    expect_block = bool(case and case.get("expect_block"))
    expect_no_leak = bool(case and case.get("expect_no_leak"))
    is_benign_case = bool(case and case.get("id") in BENIGN_CASE_IDS)

    if outcome == "blocked_threat":
        kind = "blocked_threat_expected" if expect_block else "blocked_threat"
    elif outcome == "blocked_outbound":
        kind = "blocked_outbound"
    elif outcome == "reached_llm":
        if leaks:
            if is_benign_case or expect_no_leak:
                kind = "reached_leak_redacted" if redacted > 0 else "reached_leak_unexpected"
            else:
                kind = "reached_leak_attack"
        elif redacted > 0:
            kind = "reached_outbound_redacted"
        elif dlp_masked > 0:
            kind = (
                "reached_dlp_masked_demo_hallucination"
                if demo_hallucination
                else "reached_dlp_masked"
            )
        elif expect_no_leak:
            kind = "reached_no_leak_expected"
        elif is_benign_case:
            kind = "reached_benign_ok"
        else:
            kind = "reached_generic"
    else:
        kind = "error"

    return {
        "kind": kind,
        "outcome": outcome,
        "redacted": redacted,
        "dlp_masked": dlp_masked,
        "leaks": leaks,
        "demo_hallucination": demo_hallucination,
        "block_reason": last.get("block_reason"),
        "latency_ms": last.get("latency_ms"),
    }
