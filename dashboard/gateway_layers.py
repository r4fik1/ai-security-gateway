"""Pedagogical breakdown of the gateway pipeline (UI only — the logic lives in ``app/``)."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from dashboard.gateway_utils import format_block_reason


def _step(
    icon: str,
    label: str,
    summary: str,
    detail: Optional[str] = None,
) -> Dict[str, str]:
    out: Dict[str, str] = {"icon": icon, "label": label, "summary": summary}
    if detail:
        out["detail"] = detail
    return out


def build_gateway_layer_timeline(
    cfg: Dict[str, Any],
    last_assistant_msg: Dict[str, Any],
) -> List[Dict[str, str]]:
    """
    Summarize what the gateway did in the last turn.

    Uses observability headers and the block reason returned by the API.
    """
    headers = {k.lower(): v for k, v in (last_assistant_msg.get("gateway_headers") or {}).items()}
    block_reason = last_assistant_msg.get("block_reason")
    is_blocked = bool(block_reason)
    is_ok = last_assistant_msg.get("status") == "ok"
    threat_on = bool(cfg.get("threat", True))
    dlp_on = bool(cfg.get("dlp", True))
    judge_on = bool(cfg.get("judge"))

    steps: List[Dict[str, str]] = []

    if not threat_on:
        steps.append(_step("⏭️", "Threat Engine", "Disabled for this request"))
    elif is_blocked:
        meta = format_block_reason(block_reason)
        steps.append(_step("✅", "Threat L1–L3", "Pre-filters passed"))
        if judge_on:
            steps.append(
                _step(
                    "✅",
                    "L3.5 LLM-judge",
                    f"Model: `{cfg.get('judge_model') or '—'}`",
                )
            )
        steps.append(
            _step(
                "🛑",
                meta.get("layer", "Threat Engine"),
                meta.get("summary", "Blocked"),
                meta.get("detail"),
            )
        )
    elif is_ok:
        l4 = cfg.get("l4_model") or "gateway config"
        steps.append(_step("✅", "Threat L1–L3", "Sanitization, length and regex OK"))
        if judge_on:
            steps.append(
                _step(
                    "✅",
                    "L3.5 LLM-judge",
                    f"No block · `{cfg.get('judge_model') or '—'}`",
                )
            )
        steps.append(_step("✅", "L4 semantic", f"No block · `{l4}`"))

    if not dlp_on:
        steps.append(_step("⏭️", "DLP (Privacy Engine)", "Disabled"))
    elif is_blocked:
        ner = ", ".join(cfg.get("ner_labels") or ["PERSON"])
        steps.append(
            _step("⏭️", "DLP (Privacy Engine)", f"Not applied (earlier block) · NER: {ner}")
        )
    else:
        masked = headers.get("x-gateway-dlp-masked-count", "0")
        ner = ", ".join(cfg.get("ner_labels") or ["PERSON"])
        steps.append(
            _step(
                "✅",
                "DLP inbound",
                f"{masked} entity(ies) masked · NER: {ner}",
            )
        )

    if is_ok:
        steps.append(_step("✅", "LiteLLM → victim LLM", "Request forwarded to the model"))
        steps.append(
            _step(
                "✅",
                "Deanonymize outbound",
                "Tokens replaced with original PII for the client (reversible per request)",
            )
        )
        outbound_applied = headers.get("x-gateway-outbound-dlp-applied") == "true"
        redacted = int(headers.get("x-gateway-outbound-redacted-count", "0") or "0")
        if outbound_applied:
            if redacted > 0:
                steps.append(
                    _step(
                        "🛡️",
                        "DLP outbound",
                        f"{redacted} secret(s) redacted in the response",
                    )
                )
            else:
                steps.append(
                    _step("✅", "DLP outbound", "No honeytokens or credentials in the output")
                )
        elif cfg.get("dlp") or cfg.get("threat") or cfg.get("dlp_outbound", True):
            steps.append(_step("⏭️", "DLP outbound", "Disabled for this request"))

    elif block_reason and "outbound" in (block_reason or ""):
        steps.append(
            _step(
                "🛑",
                "DLP outbound",
                "LLM response blocked due to a secret leak",
                block_reason,
            )
        )

    return steps
