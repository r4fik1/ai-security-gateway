"""
OpenAI-compatible schemas for ``/v1/chat/completions``.

A deliberate subset of the official contract, sufficient for B2B clients that
only change the Base URL; omitted fields are forwarded via ``extra`` in the
router when convenient in future sprints.
"""

from __future__ import annotations

from typing import Any, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class ChatMessage(BaseModel):
    """OpenAI-style conversation message."""

    role: Literal["system", "user", "assistant", "tool", "function"]
    content: Optional[str] = None
    name: Optional[str] = None

    model_config = ConfigDict(extra="allow")


class ChatCompletionRequest(BaseModel):
    """
    POST body compatible with ``https://api.openai.com/v1/chat/completions``.

    Attributes:
        model: LiteLLM identifier (OpenAI, Anthropic, local providers).
        messages: Message history following the chat protocol.
        stream: If ``True``, this sprint responds with ``501`` (not implemented).
    """

    model: str = Field(..., description="Target model (e.g. gpt-4o, claude-3-5-haiku-20241022).")
    messages: List[ChatMessage] = Field(..., min_length=1)
    temperature: Optional[float] = Field(default=None, ge=0, le=2)
    top_p: Optional[float] = Field(default=None, ge=0, le=1)
    n: Optional[int] = Field(default=None, ge=1)
    stream: Optional[bool] = False
    max_tokens: Optional[int] = Field(default=None, ge=1)
    presence_penalty: Optional[float] = Field(default=None, ge=-2, le=2)
    frequency_penalty: Optional[float] = Field(default=None, ge=-2, le=2)
    user: Optional[str] = None
    gateway_mock_llm_response: Optional[str] = Field(
        default=None,
        description="Eval/demo extension: fixed assistant text without calling the LLM.",
    )

    model_config = ConfigDict(extra="allow")


class ChatCompletionMessage(BaseModel):
    """Assistant message inside ``choices`` (providers may vary the role)."""

    role: str = "assistant"
    content: Optional[str] = None

    model_config = ConfigDict(extra="allow")


class ChatCompletionChoice(BaseModel):
    """A single entry in the ``choices`` array."""

    index: int
    message: ChatCompletionMessage
    finish_reason: Optional[str] = None
    logprobs: Optional[Any] = None

    model_config = ConfigDict(extra="allow")


class CompletionUsage(BaseModel):
    """Standard OpenAI ``usage`` block."""

    prompt_tokens: int = 0
    completion_tokens: int = 0
    total_tokens: int = 0

    model_config = ConfigDict(extra="allow")


class ChatCompletionResponse(BaseModel):
    """JSON response compatible with OpenAI clients."""

    id: str
    object: Literal["chat.completion"] = "chat.completion"
    created: int
    model: str
    choices: List[ChatCompletionChoice]
    usage: Optional[CompletionUsage] = None

    model_config = ConfigDict(extra="allow")
