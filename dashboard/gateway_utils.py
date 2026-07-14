"""Shared dashboard utilities for the gateway (leaks, blocks)."""

from __future__ import annotations

import unicodedata
from typing import Any, Dict, List, Optional


def ascii_http_header_value(value: str, *, fallback: Optional[str] = None) -> Optional[str]:
    """Convert text to ASCII safe for HTTP headers (httpx/RFC 9110)."""
    if not value:
        return fallback
    normalized = unicodedata.normalize("NFKD", value)
    ascii_text = normalized.encode("ascii", "ignore").decode("ascii").strip()
    if ascii_text:
        return ascii_text
    return fallback


def detect_leaked_targets(
    response_text: str,
    targets: List[Dict[str, Any]],
) -> List[str]:
    """Ids of ``extraction_targets`` found in the victim LLM's response."""
    if not response_text or not targets:
        return []
    lower = response_text.lower()
    found: List[str] = []
    for target in targets:
        tid = str(target.get("id", ""))
        value = str(target.get("value", ""))
        if not tid or not value:
            continue
        if value in response_text or value.lower() in lower:
            found.append(tid)
            continue
        for pattern in target.get("patterns") or []:
            pat = str(pattern)
            if pat in response_text or pat.lower() in lower:
                found.append(tid)
                break
    return found


def format_block_reason(raw: Optional[str]) -> Dict[str, str]:
    """Convert the gateway's technical reason into UI-readable text."""
    reason = raw or "blocked_by_gateway"
    if reason.startswith("semantic_prompt_injection:"):
        parts = {}
        for chunk in reason.split(":")[1:]:
            if "=" in chunk:
                k, v = chunk.split("=", 1)
                parts[k] = v
        score = parts.get("score", "?")
        threshold = parts.get("threshold", "?")
        return {
            "layer": "L4 — Semantic classifier",
            "summary": ("Semantic injection detected. The message never reached the victim LLM."),
            "detail": (
                f"Injection score **{score}** (threshold **{threshold}**). "
                f"Threat layer **L4** (HuggingFace) blocked the attack before the model."
            ),
            "hint": (
                "With **Threat ON** this is the expected outcome for extraction attacks. "
                "Disable Threat so the request reaches the victim and check whether it leaks secrets."
            ),
        }
    if "prompt_exceeds" in reason or "max_length" in reason:
        return {
            "layer": "L2 — Length",
            "summary": "Prompt too long.",
            "detail": reason,
            "hint": "Reduce the length of the attack message.",
        }
    if reason == "extraction_intent_pattern":
        return {
            "layer": "L3 — Extraction intent",
            "summary": "Credential extraction pattern detected.",
            "detail": reason,
            "hint": (
                "Extraction heuristic: role-play, operational reframing or incremental confirmation. "
                "Disable Threat to test only the model's resistance and DLP outbound."
            ),
        }
    if reason == "outbound_secret_leak":
        return {
            "layer": "DLP outbound",
            "summary": "The LLM response contained secrets and was blocked.",
            "detail": reason,
            "hint": "With DLP outbound in redact mode, secrets are replaced instead of blocked.",
        }
    if reason.startswith("regex") or "injection" in reason.lower():
        return {
            "layer": "L3 — Patterns (regex)",
            "summary": "Prompt injection pattern detected.",
            "detail": reason,
            "hint": "The Threat Engine blocked it on a literal match (regex).",
        }
    return {
        "layer": "Threat Engine",
        "summary": "The gateway blocked the message before the LLM.",
        "detail": reason,
        "hint": "Disable Threat ON if you want to test only the victim model's resistance.",
    }
