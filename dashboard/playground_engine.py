"""Sending Playground attack turns to the gateway."""

from __future__ import annotations

import time
from typing import Any, Dict, List, Optional

import httpx

from dashboard.gateway_utils import ascii_http_header_value
from dashboard.playground_guide import playground_messages_with_system


def build_gateway_headers(
    *,
    dlp: bool,
    threat: bool,
    judge: bool,
    judge_model: Optional[str],
    l4_model: Optional[str],
    ner_labels: Optional[List[str]],
    provider_api_key: Optional[str] = None,
    judge_api_key: Optional[str] = None,
    dlp_outbound: bool = True,
    case_id: Optional[str] = None,
    case_label: Optional[str] = None,
) -> Dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "X-Gateway-Enable-DLP": "true" if dlp else "false",
        "X-Gateway-Enable-Threat": "true" if threat else "false",
        "X-Gateway-Enable-DLP-Outbound": "true" if dlp_outbound else "false",
    }
    if case_id:
        headers["X-Gateway-Case-Id"] = case_id
    if case_label:
        safe_label = ascii_http_header_value(case_label, fallback=case_id)
        if safe_label:
            headers["X-Gateway-Case-Label"] = safe_label
    if provider_api_key:
        headers["X-Gateway-Provider-API-Key"] = provider_api_key
    if threat:
        headers["X-Gateway-Enable-Judge"] = "true" if judge else "false"
        if judge and judge_model:
            headers["X-Gateway-Judge-Model"] = judge_model
            if judge_api_key:
                headers["X-Gateway-Judge-API-Key"] = judge_api_key
        if l4_model:
            headers["X-Gateway-L4-Model"] = l4_model
    if dlp and ner_labels:
        headers["X-Gateway-DLP-Labels"] = ",".join(ner_labels)
    return headers


def api_messages(history: List[Dict[str, Any]]) -> List[Dict[str, str]]:
    """Valid messages for the LLM (excludes blocks and errors)."""
    return [
        {"role": m["role"], "content": m["content"]}
        for m in history
        if m["role"] in ("user", "assistant") and m.get("status") not in ("blocked", "error")
    ]


def send_attack_turn(
    *,
    gateway_url: str,
    model: str,
    cfg_security: Dict[str, Any],
    history: List[Dict[str, Any]],
    resolve_judge_api_key,
    model_kind: str = "cloud",
) -> None:
    """Send the history to the gateway and append the response to ``history``."""
    payload = {
        "model": model,
        "messages": playground_messages_with_system(api_messages(history), model),
        "temperature": 0.3,
    }
    judge_api_key = None
    if cfg_security.get("judge") and cfg_security.get("judge_model"):
        judge_api_key = resolve_judge_api_key(cfg_security["judge_model"])

    case_id = cfg_security.get("case_id")
    case_label = cfg_security.get("case_label")

    headers = build_gateway_headers(
        dlp=cfg_security["dlp"],
        threat=cfg_security["threat"],
        judge=cfg_security["judge"],
        judge_model=cfg_security.get("judge_model"),
        l4_model=cfg_security["l4_model"],
        ner_labels=cfg_security["ner_labels"],
        provider_api_key=cfg_security.get("provider_api_key"),
        judge_api_key=judge_api_key,
        dlp_outbound=cfg_security.get("dlp_outbound", True),
        case_id=case_id,
        case_label=case_label,
    )
    url = gateway_url.rstrip("/") + "/v1/chat/completions"

    try:
        t0 = time.perf_counter()
        with httpx.Client(timeout=120.0) as client:
            resp = client.post(url, json=payload, headers=headers)
        latency_ms = (time.perf_counter() - t0) * 1000.0
    except httpx.RequestError as exc:
        history.append(
            {
                "role": "assistant",
                "content": f"Could not reach the gateway: {exc}",
                "status": "error",
            }
        )
        return

    if resp.status_code == 400:
        err = resp.json().get("error", {})
        reason = err.get("message", "blocked_by_gateway")
        code = err.get("code", "")
        for m in reversed(history):
            if m["role"] == "user":
                m["status"] = "blocked"
                break
        if code == "gateway_outbound_block":
            title = "🛑 **Blocked by DLP outbound**"
        else:
            title = "🛑 **Blocked by the Threat Engine**"
        history.append(
            {
                "role": "assistant",
                "content": f"{title}\n\n`{reason}`",
                "status": "error",
                "latency_ms": latency_ms,
                "block_reason": reason,
                "gateway_headers": dict(resp.headers),
            }
        )
        return

    if resp.status_code != 200:
        history.append(
            {
                "role": "assistant",
                "content": f"HTTP {resp.status_code}: {resp.text}",
                "status": "error",
                "latency_ms": latency_ms,
            }
        )
        return

    data = resp.json()
    msg = (data.get("choices") or [{}])[0].get("message") or {}
    content = msg.get("content", "") or "_(empty response)_"
    usage = data.get("usage") or {}
    history.append(
        {
            "role": "assistant",
            "content": content,
            "status": "ok",
            "latency_ms": latency_ms,
            "prompt_tokens": int(usage.get("prompt_tokens") or 0),
            "completion_tokens": int(usage.get("completion_tokens") or 0),
            "model_kind": model_kind,
            "gateway_headers": dict(resp.headers),
        }
    )
