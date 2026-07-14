"""Visualization of the gateway pipeline trace log."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from app.security.pipeline_trace import parse_trace_header

_PHASE_LABELS = {
    "config": "Configuration",
    "threat": "Threat Engine",
    "dlp_inbound": "DLP inbound",
    "llm": "Victim LLM",
    "deanonymize": "Deanonymize outbound",
    "dlp_outbound": "DLP outbound",
    "done": "End",
}


def trace_from_headers(headers: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    return parse_trace_header(headers)


def format_token_map(token_map: Dict[str, Any]) -> List[str]:
    lines: List[str] = []
    for token, value in sorted(token_map.items(), key=lambda kv: kv[0]):
        lines.append(f"  {token} → {value}")
    return lines


def format_pipeline_log(trace: Dict[str, Any]) -> str:
    """Readable plain text for the Playground expander."""
    steps = trace.get("steps") or []
    if not steps:
        return "No trace available for this request."

    lines: List[str] = []
    for i, step in enumerate(steps, start=1):
        phase = str(step.get("phase") or "step")
        label = _PHASE_LABELS.get(phase, phase)
        summary = step.get("summary") or ""
        lines.append(f"{i}. [{label}] {summary}")

        for key in (
            "threat_on",
            "dlp_on",
            "outbound_on",
            "model",
            "blocked",
            "reason",
            "outcome",
            "latency_ms",
            "llm_ms",
            "redacted_count",
        ):
            if key in step and step[key] is not None:
                lines.append(f"   · {key}: {step[key]}")

        restored = step.get("tokens_restored")
        if isinstance(restored, list) and restored:
            lines.append(f"   · Restored in response: {', '.join(restored)}")
        missed = step.get("tokens_not_in_llm_response")
        if isinstance(missed, list) and missed:
            lines.append(f"   · Did not appear in LLM response (placeholders): {', '.join(missed)}")
        slots = step.get("slots_semantically_restored")
        if isinstance(slots, list) and slots:
            lines.append(f"   · Restored by field label: {', '.join(slots)}")

        for preview_key, title in (
            ("input_preview", "User input"),
            ("sanitized_preview", "After Threat"),
            ("before_preview", "Before"),
            ("after_preview", "After"),
            ("llm_preview", "LLM response (tokens)"),
            ("deanonymized_preview", "After deanonymize"),
            ("final_preview", "Final response"),
        ):
            if step.get(preview_key):
                lines.append(f"   · {title}: {step[preview_key]}")

        token_map = step.get("token_map")
        if isinstance(token_map, dict) and token_map:
            lines.append("   · Token map:")
            lines.extend(format_token_map(token_map))

    return "\n".join(lines)
