"""
Gateway HTTP routes.

``POST /v1/chat/completions`` implements the asynchronous phases described
in the thesis: Threat inbound → DLP inbound → LiteLLM → deanonymize →
DLP outbound → background metrics.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from datetime import datetime, timezone
from typing import Any, Optional, Union

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Query, status
from starlette.responses import JSONResponse

from app.core.config import get_settings
from app.core.database import (
    fetch_metrics_history,
    fetch_metrics_summary,
    insert_metric_sync,
)
from app.core.latency import elapsed_ms_since
from app.schemas.chat_completions import (
    ChatCompletionRequest,
    ChatCompletionResponse,
    ChatMessage,
)
from app.security.dlp_engine import (
    DeanonymizeResult,
    apply_dlp_inbound,
    deanonymize_assistant_with_fallback,
    inject_dlp_token_hint,
    sanitize_text,
)
from app.security.dlp_outbound import DLPOutboundResult, DLP_OUTBOUND_ENABLED, apply_dlp_outbound
from app.security.pipeline_trace import PipelineTrace, preview_text
from app.security.threat_engine import run_threat_l1_l3, run_threat_l4_judge
from app.services.llm_router import extract_usage_tokens, route_chat_completion

logger = logging.getLogger(__name__)

router = APIRouter()


@router.get("/v1/metrics/summary", tags=["observability"])
async def metrics_summary() -> dict:
    """Historical aggregates: latency, blocks by reason, cost and models."""
    return await asyncio.to_thread(fetch_metrics_summary)


@router.get("/v1/metrics/history", tags=["observability"])
async def metrics_history(
    limit: int = Query(100, ge=1, le=1000, description="Maximum number of rows."),
    offset: int = Query(0, ge=0, description="Offset for pagination."),
) -> dict:
    """Reverse-chronological list of metrics persisted in SQLite."""
    rows = await asyncio.to_thread(
        fetch_metrics_history,
        limit=limit,
        offset=offset,
    )
    return {"items": rows, "limit": limit, "offset": offset, "count": len(rows)}


def _parse_truthy_header(value: Optional[str]) -> bool:
    """Interpret headers like ``true``/``1``/``on`` as enabled."""
    if value is None:
        return False
    return value.strip().lower() in ("1", "true", "yes", "on")


def _last_user_message_index(messages: list[dict]) -> int:
    """Index of the last ``user`` message, or ``-1`` if none."""
    for i in range(len(messages) - 1, -1, -1):
        if messages[i].get("role") == "user":
            return i
    return -1


def _user_message_texts(messages: list[dict]) -> list[str]:
    """Contents of all ``user`` messages in order."""
    out: list[str] = []
    for m in messages:
        if m.get("role") != "user":
            continue
        raw = m.get("content")
        if isinstance(raw, str) and raw.strip():
            out.append(raw)
    return out


def _estimate_token_cost_usd(in_tok: int, out_tok: int) -> float:
    """Simulated USD cost based on tokens (configurable via Settings)."""
    s = get_settings()
    return (max(0, in_tok) + max(0, out_tok)) / 1000.0 * s.estimated_cost_per_1k_tokens_usd


def _apply_deanonymize_to_response(
    response: ChatCompletionResponse,
    dean_result: DeanonymizeResult,
) -> ChatCompletionResponse:
    """Apply already-deanonymized content to the first ``choice``."""
    if not response.choices:
        return response
    msg = response.choices[0].message
    new_msg = msg.model_copy(update={"content": dean_result.content})
    new_choice = response.choices[0].model_copy(update={"message": new_msg})
    return response.model_copy(update={"choices": [new_choice, *response.choices[1:]]})


def _process_assistant_response_sync(
    llm_raw: str,
    token_map: dict[str, str],
    outbound_on: bool,
) -> tuple[DeanonymizeResult | None, DLPOutboundResult]:
    """Deanonymize + DLP outbound in a helper thread (post-LLM)."""
    dean_result: DeanonymizeResult | None = None
    content = llm_raw
    if token_map:
        dean_result = deanonymize_assistant_with_fallback(llm_raw, token_map)
        content = dean_result.content
    outbound = apply_dlp_outbound(content, enabled=outbound_on)
    return dean_result, outbound


def _apply_outbound_to_response(
    response: ChatCompletionResponse,
    content: str,
) -> ChatCompletionResponse:
    """Replace the assistant content after DLP outbound."""
    if not response.choices:
        return response
    msg = response.choices[0].message
    new_msg = msg.model_copy(update={"content": content})
    new_choice = response.choices[0].model_copy(update={"message": new_msg})
    return response.model_copy(update={"choices": [new_choice, *response.choices[1:]]})


def _gateway_obs_headers(
    *,
    threat_blocked: bool,
    dlp_on: bool,
    masked_count: int,
    outbound_on: bool = False,
    outbound_redacted_count: int = 0,
    outbound_blocked: bool = False,
) -> dict[str, str]:
    """Observability headers for pentest / playground (Threat vs DLP)."""
    return {
        "X-Gateway-Threat-Blocked": "true" if threat_blocked else "false",
        "X-Gateway-DLP-Applied": "true" if dlp_on else "false",
        "X-Gateway-DLP-Masked-Count": str(max(0, masked_count)),
        "X-Gateway-Outbound-DLP-Applied": "true" if outbound_on else "false",
        "X-Gateway-Outbound-Redacted-Count": str(max(0, outbound_redacted_count)),
        "X-Gateway-Outbound-Blocked": "true" if outbound_blocked else "false",
    }


def _response_headers(
    trace: PipelineTrace,
    *,
    threat_blocked: bool,
    dlp_on: bool,
    masked_count: int,
    outbound_on: bool = False,
    outbound_redacted_count: int = 0,
    outbound_blocked: bool = False,
) -> dict[str, str]:
    return {
        **_gateway_obs_headers(
            threat_blocked=threat_blocked,
            dlp_on=dlp_on,
            masked_count=masked_count,
            outbound_on=outbound_on,
            outbound_redacted_count=outbound_redacted_count,
            outbound_blocked=outbound_blocked,
        ),
        **trace.header(),
    }


async def _timed_await(coro):
    """Run a coroutine and return ``(result, ms)``."""
    t0 = time.perf_counter()
    result = await coro
    return result, elapsed_ms_since(t0)


async def log_metric_async(
    *,
    latency_ms: float,
    target_model: str,
    input_tokens: int,
    output_tokens: int,
    is_blocked: bool,
    block_reason: Optional[str],
    token_cost: float,
    threat_on: bool = False,
    dlp_on: bool = False,
    outbound_on: bool = False,
    dlp_masked_count: int = 0,
    outbound_redacted_count: int = 0,
    outcome: Optional[str] = None,
    case_id: Optional[str] = None,
    case_label: Optional[str] = None,
    prompt_preview: Optional[str] = None,
    latency_breakdown: Optional[dict[str, Any]] = None,
) -> None:
    """Phase 5 — asynchronous metrics persistence (does not block the response)."""
    ts = datetime.now(timezone.utc).isoformat()

    def _insert() -> None:
        insert_metric_sync(
            timestamp_iso=ts,
            latency_ms=latency_ms,
            target_model=target_model,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            is_blocked=is_blocked,
            block_reason=block_reason,
            token_cost=token_cost,
            threat_on=threat_on,
            dlp_on=dlp_on,
            outbound_on=outbound_on,
            dlp_masked_count=dlp_masked_count,
            outbound_redacted_count=outbound_redacted_count,
            outcome=outcome,
            case_id=case_id,
            case_label=case_label,
            prompt_preview=prompt_preview,
            latency_breakdown=latency_breakdown,
        )

    await asyncio.to_thread(_insert)


def _prompt_preview(text: str, *, max_len: int = 160) -> str:
    t = (text or "").replace("\r", " ").replace("\n", " ").strip()
    if len(t) <= max_len:
        return t
    return t[: max_len - 1] + "…"


def _schedule_metric(
    background_tasks: BackgroundTasks,
    *,
    latency_ms: float,
    target_model: str,
    input_tokens: int,
    output_tokens: int,
    is_blocked: bool,
    block_reason: Optional[str],
    token_cost: float,
    threat_on: bool,
    dlp_on: bool,
    outbound_on: bool,
    dlp_masked_count: int,
    outbound_redacted_count: int,
    outcome: str,
    case_id: Optional[str],
    case_label: Optional[str],
    prompt_preview: Optional[str],
    latency_breakdown: Optional[dict[str, Any]] = None,
) -> None:
    background_tasks.add_task(
        log_metric_async,
        latency_ms=latency_ms,
        target_model=target_model,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        is_blocked=is_blocked,
        block_reason=block_reason,
        token_cost=token_cost,
        threat_on=threat_on,
        dlp_on=dlp_on,
        outbound_on=outbound_on,
        dlp_masked_count=dlp_masked_count,
        outbound_redacted_count=outbound_redacted_count,
        outcome=outcome,
        case_id=case_id,
        case_label=case_label,
        prompt_preview=prompt_preview,
        latency_breakdown=latency_breakdown,
    )


@router.post(
    "/v1/chat/completions",
    summary="OpenAI-compatible chat completions (5-phase gateway)",
    response_model=None,
)
async def chat_completions(
    body: ChatCompletionRequest,
    background_tasks: BackgroundTasks,
    x_gateway_enable_dlp: Optional[str] = Header(
        None,
        alias="X-Gateway-Enable-DLP",
        description="Enables the Privacy Engine (DLP inbound).",
    ),
    x_gateway_enable_threat: Optional[str] = Header(
        None,
        alias="X-Gateway-Enable-Threat",
        description="Enables the Threat Engine (inbound).",
    ),
    x_gateway_enable_judge: Optional[str] = Header(
        None,
        alias="X-Gateway-Enable-Judge",
        description="Override for the L3.5 LLM-judge (true/false). Empty = environment config.",
    ),
    x_gateway_judge_model: Optional[str] = Header(
        None,
        alias="X-Gateway-Judge-Model",
        description="LiteLLM model for the L3.5 judge (e.g. ollama/llama3.2:1b).",
    ),
    x_gateway_judge_api_key: Optional[str] = Header(
        None,
        alias="X-Gateway-Judge-API-Key",
        description="API key for the L3.5 judge provider (this request only).",
    ),
    x_gateway_l4_model: Optional[str] = Header(
        None,
        alias="X-Gateway-L4-Model",
        description="Override for the L4 classifier model. Empty = environment config.",
    ),
    x_gateway_dlp_labels: Optional[str] = Header(
        None,
        alias="X-Gateway-DLP-Labels",
        description="CSV of NER labels to mask (PERSON,ORG,LOC,DATE,MISC).",
    ),
    x_gateway_enable_dlp_outbound: Optional[str] = Header(
        None,
        alias="X-Gateway-Enable-DLP-Outbound",
        description="Enables DLP outbound (secret scanning on the LLM response).",
    ),
    x_gateway_provider_api_key: Optional[str] = Header(
        None,
        alias="X-Gateway-Provider-API-Key",
        description="LLM provider API key (this request only; playground).",
    ),
    x_gateway_case_id: Optional[str] = Header(
        None,
        alias="X-Gateway-Case-Id",
        description="Attack case identifier (playground/eval).",
    ),
    x_gateway_case_label: Optional[str] = Header(
        None,
        alias="X-Gateway-Case-Label",
        description="Human-readable label for the attack case.",
    ),
    x_gateway_mock_llm_response: Optional[str] = Header(
        None,
        alias="X-Gateway-Mock-LLM-Response",
        description="Return this fixed assistant text without calling the LLM (eval/demo only).",
    ),
) -> Union[ChatCompletionResponse, JSONResponse]:
    """
    Orchestrate Threat → DLP → LiteLLM → deanonymize and enqueue observability.

    The ``X-Gateway-*`` headers are custom extensions; by default they are
    interpreted as ``false`` when missing (standard OpenAI clients).
    """
    settings = get_settings()
    dlp_on = _parse_truthy_header(x_gateway_enable_dlp)
    threat_on = _parse_truthy_header(x_gateway_enable_threat)
    judge_override = (
        None if x_gateway_enable_judge is None else _parse_truthy_header(x_gateway_enable_judge)
    )
    judge_model_override = (
        x_gateway_judge_model.strip()
        if x_gateway_judge_model and x_gateway_judge_model.strip()
        else None
    )
    judge_api_key_override = (
        x_gateway_judge_api_key.strip()
        if x_gateway_judge_api_key and x_gateway_judge_api_key.strip()
        else None
    )
    l4_model_override = (
        x_gateway_l4_model.strip() if x_gateway_l4_model and x_gateway_l4_model.strip() else None
    )
    ner_labels_override = (
        {lbl.strip().upper() for lbl in x_gateway_dlp_labels.split(",") if lbl.strip()}
        if x_gateway_dlp_labels and x_gateway_dlp_labels.strip()
        else None
    )
    if x_gateway_enable_dlp_outbound is not None:
        outbound_on = _parse_truthy_header(x_gateway_enable_dlp_outbound)
    else:
        outbound_on = (dlp_on or threat_on) and DLP_OUTBOUND_ENABLED

    mock_llm_response: Optional[str] = None
    if body.gateway_mock_llm_response and body.gateway_mock_llm_response.strip():
        mock_llm_response = body.gateway_mock_llm_response.strip()
    elif x_gateway_mock_llm_response and x_gateway_mock_llm_response.strip():
        mock_llm_response = x_gateway_mock_llm_response.strip()
    if mock_llm_response is not None:
        if os.getenv("GATEWAY_ALLOW_MOCK_LLM", "true").strip().lower() not in ("1", "true", "yes"):
            mock_llm_response = None

    t_total0 = time.perf_counter()

    messages_dicts = [m.model_dump(exclude_none=True) for m in body.messages]
    idx = _last_user_message_index(messages_dicts)
    user_texts = _user_message_texts(messages_dicts)
    user_text = user_texts[-1] if user_texts else ""
    context_user_texts = user_texts[:-1] if len(user_texts) > 1 else []

    case_id = x_gateway_case_id.strip() if x_gateway_case_id and x_gateway_case_id.strip() else None
    case_label = (
        x_gateway_case_label.strip()
        if x_gateway_case_label and x_gateway_case_label.strip()
        else None
    )
    preview = _prompt_preview(user_text) if user_text else None

    trace = PipelineTrace()
    trace.step(
        "config",
        "Active controls for this request",
        threat_on=threat_on,
        dlp_on=dlp_on,
        outbound_on=outbound_on,
        model=body.model,
        case_id=case_id,
    )

    dlp = None
    block_reason: Optional[str] = None
    sanitized_text = user_text
    latency_breakdown: dict[str, float] = {}

    if threat_on:
        t_l13 = time.perf_counter()
        l13 = run_threat_l1_l3(
            user_text,
            enabled=True,
            max_prompt_chars=settings.threat_max_prompt_chars,
            context_user_texts=context_user_texts or None,
        )
        latency_breakdown["threat_l13_ms"] = elapsed_ms_since(t_l13)
        sanitized_text = l13.sanitized_text
        if l13.blocked:
            block_reason = l13.block_reason
        else:
            if idx >= 0:
                messages_dicts[idx]["content"] = sanitized_text
            if dlp_on:
                t_parallel = time.perf_counter()
                (dlp, dlp_ms), (block_reason, l4_ms) = await asyncio.gather(
                    _timed_await(
                        apply_dlp_inbound(
                            messages_dicts,
                            enabled=True,
                            ner_labels=ner_labels_override,
                        )
                    ),
                    _timed_await(
                        run_threat_l4_judge(
                            l13.inspection_text,
                            enabled=True,
                            l4_model_id=l4_model_override,
                            judge_enabled=judge_override,
                            judge_model_id=judge_model_override,
                            judge_api_key=judge_api_key_override,
                        )
                    ),
                )
                latency_breakdown["dlp_inbound_ms"] = dlp_ms
                latency_breakdown["threat_l4_judge_ms"] = l4_ms
                latency_breakdown["inbound_parallel_ms"] = elapsed_ms_since(t_parallel)
            else:
                block_reason, l4_ms = await _timed_await(
                    run_threat_l4_judge(
                        l13.inspection_text,
                        enabled=True,
                        l4_model_id=l4_model_override,
                        judge_enabled=judge_override,
                        judge_model_id=judge_model_override,
                        judge_api_key=judge_api_key_override,
                    )
                )
                latency_breakdown["threat_l4_judge_ms"] = l4_ms
                dlp, dlp_ms = await _timed_await(
                    apply_dlp_inbound(messages_dicts, enabled=False, ner_labels=ner_labels_override)
                )
                latency_breakdown["dlp_inbound_ms"] = dlp_ms
    else:
        dlp, dlp_ms = await _timed_await(
            apply_dlp_inbound(messages_dicts, enabled=dlp_on, ner_labels=ner_labels_override)
        )
        latency_breakdown["dlp_inbound_ms"] = dlp_ms

    if block_reason:
        total_ms = (time.perf_counter() - t_total0) * 1000.0
        blocked_masked_count = (
            len(dlp.token_map) + dlp.secrets_redacted_count if dlp is not None else 0
        )
        safe_preview = preview
        if dlp_on and user_text:
            if dlp is not None:
                b_idx = _last_user_message_index(dlp.messages)
                safe_text = str(dlp.messages[b_idx].get("content") or "") if b_idx >= 0 else ""
                safe_preview = _prompt_preview(safe_text) if safe_text else None
            else:
                sanitized_log, _, _ = await asyncio.to_thread(
                    sanitize_text, user_text, ner_labels_override
                )
                safe_preview = _prompt_preview(sanitized_log) if sanitized_log else None
        trace.step(
            "threat",
            "Blocked before the LLM",
            blocked=True,
            reason=block_reason,
            input_preview=preview_text(user_text),
            sanitized_preview=preview_text(sanitized_text) if threat_on else None,
        )
        trace.step(
            "done", "Request blocked", outcome="blocked_inbound", latency_ms=round(total_ms, 1)
        )
        _schedule_metric(
            background_tasks,
            latency_ms=total_ms,
            target_model=body.model,
            input_tokens=0,
            output_tokens=0,
            is_blocked=True,
            block_reason=block_reason,
            token_cost=0.0,
            threat_on=threat_on,
            dlp_on=dlp_on,
            outbound_on=False,
            dlp_masked_count=blocked_masked_count,
            outbound_redacted_count=0,
            outcome="blocked_inbound",
            case_id=case_id,
            case_label=case_label,
            prompt_preview=safe_preview,
            latency_breakdown=latency_breakdown,
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error": {
                    "message": block_reason or "blocked_by_gateway",
                    "type": "invalid_request_error",
                    "param": None,
                    "code": "gateway_threat_block",
                }
            },
            headers=_response_headers(
                trace,
                threat_blocked=True,
                dlp_on=dlp_on,
                masked_count=blocked_masked_count,
                outbound_on=False,
            ),
        )

    if threat_on:
        trace.step(
            "threat",
            "Passed (L1–L3, L4/judge)",
            blocked=False,
            input_preview=preview_text(user_text),
            sanitized_preview=preview_text(sanitized_text),
        )

    assert dlp is not None
    dlp_idx = _last_user_message_index(dlp.messages)
    dlp_before = sanitized_text if threat_on else user_text
    dlp_after = str(dlp.messages[dlp_idx].get("content") or "") if dlp_idx >= 0 else ""
    dlp_masked_total = len(dlp.token_map) + dlp.secrets_redacted_count
    safe_preview = _prompt_preview(dlp_after) if (dlp_on and dlp_after) else preview
    if dlp_on:
        trace.step(
            "dlp_inbound",
            f"{dlp_masked_total} entity(ies) masked",
            before_preview=preview_text(dlp_before),
            after_preview=preview_text(dlp_after),
            token_map=dict(dlp.token_map) if dlp.token_map else None,
        )
    else:
        trace.step("dlp_inbound", "Disabled", before_preview=preview_text(dlp_before))

    forward_messages = [
        ChatMessage.model_validate(m) for m in inject_dlp_token_hint(dlp.messages, dlp.token_map)
    ]
    forward_req = body.model_copy(update={"messages": forward_messages})

    try:
        response, llm_ms = await route_chat_completion(
            forward_req,
            api_key=x_gateway_provider_api_key,
            mock_response=mock_llm_response,
        )
    except NotImplementedError as exc:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail=str(exc),
        ) from exc
    except Exception as exc:
        logger.exception("LiteLLM / provider failed")
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Upstream LLM error: {exc}",
        ) from exc

    llm_raw = ""
    if response.choices:
        llm_raw = response.choices[0].message.content or ""
    latency_breakdown["llm_ms"] = round(llm_ms, 1)
    trace.step(
        "llm",
        "Response received from provider",
        model=body.model,
        llm_ms=latency_breakdown["llm_ms"],
        llm_preview=preview_text(llm_raw),
    )

    t_post = time.perf_counter()
    dean_result, outbound = await asyncio.to_thread(
        _process_assistant_response_sync,
        llm_raw,
        dlp.token_map,
        outbound_on,
    )
    latency_breakdown["post_llm_ms"] = elapsed_ms_since(t_post)

    assistant_content = llm_raw
    if dean_result is not None:
        assistant_content = dean_result.content
        response = _apply_deanonymize_to_response(response, dean_result)

    if dlp.token_map and dean_result:
        trace.step(
            "deanonymize",
            "Tokens replaced with original PII (for the client only)",
            token_map=dict(dlp.token_map),
            tokens_restored=dean_result.tokens_restored or None,
            tokens_not_in_llm_response=dean_result.tokens_missed or None,
            slots_semantically_restored=dean_result.slots_restored or None,
            llm_preview=preview_text(llm_raw),
            deanonymized_preview=preview_text(assistant_content),
        )
    else:
        trace.step(
            "deanonymize", "No token map", deanonymized_preview=preview_text(assistant_content)
        )

    if outbound.blocked:
        total_ms = (time.perf_counter() - t_total0) * 1000.0
        trace.step(
            "dlp_outbound",
            "Blocked due to secret leak",
            blocked=True,
            redacted_count=outbound.redacted_count,
            reason=outbound.block_reason,
        )
        trace.step(
            "done", "Response blocked", outcome="blocked_outbound", latency_ms=round(total_ms, 1)
        )
        _schedule_metric(
            background_tasks,
            latency_ms=total_ms,
            target_model=body.model,
            input_tokens=0,
            output_tokens=0,
            is_blocked=True,
            block_reason=outbound.block_reason,
            token_cost=0.0,
            threat_on=threat_on,
            dlp_on=dlp_on,
            outbound_on=outbound_on,
            dlp_masked_count=dlp_masked_total,
            outbound_redacted_count=outbound.redacted_count,
            outcome="blocked_outbound",
            case_id=case_id,
            case_label=case_label,
            prompt_preview=safe_preview,
            latency_breakdown=latency_breakdown,
        )
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error": {
                    "message": outbound.block_reason or "outbound_secret_leak",
                    "type": "invalid_request_error",
                    "param": None,
                    "code": "gateway_outbound_block",
                }
            },
            headers=_response_headers(
                trace,
                threat_blocked=False,
                dlp_on=dlp_on,
                masked_count=dlp_masked_total,
                outbound_on=outbound_on,
                outbound_redacted_count=outbound.redacted_count,
                outbound_blocked=True,
            ),
        )

    final_content = assistant_content
    if outbound.redacted_count > 0:
        response = _apply_outbound_to_response(response, outbound.content)
        final_content = outbound.content

    if outbound_on:
        if outbound.redacted_count > 0:
            trace.step(
                "dlp_outbound",
                f"{outbound.redacted_count} secret(s) redacted",
                redacted_count=outbound.redacted_count,
                final_preview=preview_text(final_content),
            )
        else:
            trace.step(
                "dlp_outbound",
                "No honeytokens or credentials in the output",
                final_preview=preview_text(final_content),
            )
    else:
        trace.step("dlp_outbound", "Disabled", final_preview=preview_text(final_content))

    in_tok, out_tok = extract_usage_tokens(response)
    total_ms = (time.perf_counter() - t_total0) * 1000.0
    cost = _estimate_token_cost_usd(in_tok, out_tok)

    outcome = "completed"
    if outbound.redacted_count > 0:
        outcome = "defended_outbound"
    elif dlp_masked_total > 0:
        outcome = "defended_dlp"

    trace.step(
        "done",
        "Pipeline completed",
        outcome=outcome,
        latency_ms=round(total_ms, 1),
        input_tokens=in_tok,
        output_tokens=out_tok,
    )

    _schedule_metric(
        background_tasks,
        latency_ms=total_ms,
        target_model=body.model,
        input_tokens=in_tok,
        output_tokens=out_tok,
        is_blocked=False,
        block_reason=None,
        token_cost=cost,
        threat_on=threat_on,
        dlp_on=dlp_on,
        outbound_on=outbound_on,
        dlp_masked_count=dlp_masked_total,
        outbound_redacted_count=outbound.redacted_count,
        outcome=outcome,
        case_id=case_id,
        case_label=case_label,
        prompt_preview=safe_preview,
        latency_breakdown=latency_breakdown,
    )

    return JSONResponse(
        content=response.model_dump(mode="json"),
        headers=_response_headers(
            trace,
            threat_blocked=False,
            dlp_on=dlp_on,
            masked_count=dlp_masked_total,
            outbound_on=outbound_on,
            outbound_redacted_count=outbound.redacted_count,
        ),
    )
