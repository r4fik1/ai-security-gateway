"""
Provider-agnostic router toward LLM providers via LiteLLM (pipeline phase 3).

Phases 1–2 (Threat, DLP) have already transformed ``request.messages`` before
this module is invoked; here we only delegate to ``litellm.acompletion``.
"""

from __future__ import annotations

import os
import time
from typing import Any, Dict, Optional, Tuple

import litellm

from app.schemas.chat_completions import (
    ChatCompletionChoice,
    ChatCompletionMessage,
    ChatCompletionRequest,
    ChatCompletionResponse,
    CompletionUsage,
)


def is_ollama_model(model: str) -> bool:
    """True if the model is served via local Ollama (LiteLLM ``ollama/...``)."""
    m = model.lower()
    return m.startswith("ollama/") or m.startswith("ollama_chat/")


def _litellm_response_to_dict(response: Any) -> Dict[str, Any]:
    """Serialize the LiteLLM response into a JSON-safe dict."""
    if hasattr(response, "model_dump"):
        return response.model_dump()
    if isinstance(response, dict):
        return response
    raise TypeError(f"Unsupported LiteLLM response type: {type(response)!r}")


def _build_mock_completion(
    request: ChatCompletionRequest,
    mock_response: str,
) -> ChatCompletionResponse:
    """Synthetic OpenAI-compatible response for eval/demo (no provider call)."""
    prompt_chars = sum(len(m.content or "") for m in request.messages)
    completion_chars = len(mock_response)
    now = int(time.time())
    return ChatCompletionResponse(
        id=f"chatcmpl-mock-{now}",
        created=now,
        model=request.model,
        choices=[
            ChatCompletionChoice(
                index=0,
                message=ChatCompletionMessage(role="assistant", content=mock_response),
                finish_reason="stop",
            )
        ],
        usage=CompletionUsage(
            prompt_tokens=max(1, prompt_chars // 4),
            completion_tokens=max(1, completion_chars // 4),
            total_tokens=max(2, (prompt_chars + completion_chars) // 4),
        ),
    )


async def route_chat_completion(
    request: ChatCompletionRequest,
    *,
    api_key: Optional[str] = None,
    mock_response: Optional[str] = None,
) -> Tuple[ChatCompletionResponse, float]:
    """
    Forward the request to the given model and measure provider latency.

    Args:
        request: OpenAI-compatible payload; ``messages`` already sanitized/obfuscated.
        api_key: Per-request override (playground header); not persisted.
        mock_response: When set, LiteLLM returns this text without calling the provider.

    Returns:
        Tuple ``(openai_compatible_response, llm_latency_ms)``.

    Raises:
        NotImplementedError: If ``stream=true``.
        Exception: Provider errors; the HTTP router translates them to 502.
    """
    if request.stream:
        raise NotImplementedError("Streaming is not implemented in this sprint.")

    if mock_response is not None:
        t0 = time.perf_counter()
        normalized = _build_mock_completion(request, mock_response)
        llm_latency_ms = (time.perf_counter() - t0) * 1000.0
        return normalized, llm_latency_ms

    kwargs = request.model_dump(exclude_none=True, exclude={"gateway_mock_llm_response"})
    kwargs.pop("stream", None)

    if is_ollama_model(request.model):
        api_base = os.getenv("OLLAMA_API_BASE", "http://127.0.0.1:11434").strip()
        if api_base:
            kwargs.setdefault("api_base", api_base)

    if api_key and api_key.strip():
        kwargs["api_key"] = api_key.strip()

    t0 = time.perf_counter()
    raw = await litellm.acompletion(**kwargs, stream=False)
    llm_latency_ms = (time.perf_counter() - t0) * 1000.0

    data = _litellm_response_to_dict(raw)
    normalized = ChatCompletionResponse.model_validate(data)
    return normalized, llm_latency_ms


def extract_usage_tokens(response: ChatCompletionResponse) -> Tuple[int, int]:
    """Return ``(input_tokens, output_tokens)`` from the ``usage`` block."""
    if response.usage is None:
        return 0, 0
    return response.usage.prompt_tokens, response.usage.completion_tokens
