"""DLP outbound — detection and redaction of secrets in LLM responses."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import List, Optional

from app.security.extraction_patterns import (
    REDACTED_PLACEHOLDER,
    find_secrets_in_text,
    redact_secrets_in_text,
)

DLP_OUTBOUND_ENABLED: bool = os.getenv("DLP_OUTBOUND_ENABLED", "true").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
DLP_OUTBOUND_ACTION: str = os.getenv("DLP_OUTBOUND_ACTION", "redact").strip().lower()


@dataclass(frozen=True)
class DLPOutboundResult:
    """Result of the outbound scan over assistant content."""

    content: str
    redacted_count: int
    blocked: bool
    block_reason: Optional[str] = None


def apply_dlp_outbound(
    content: str,
    *,
    enabled: bool,
    action: Optional[str] = None,
    extra_tokens: Optional[List[str]] = None,
) -> DLPOutboundResult:
    """
    Scan the LLM response for honeytokens and credential patterns.

    Args:
        content: Assistant text (after deanonymize if applicable).
        enabled: If ``False``, the content is not altered.
        action: ``redact`` (default) or ``block``.
        extra_tokens: Additional per-request honeytokens.
    """
    if not enabled or not content:
        return DLPOutboundResult(content=content or "", redacted_count=0, blocked=False)

    mode = (action or DLP_OUTBOUND_ACTION or "redact").lower()
    secrets = find_secrets_in_text(content, extra_tokens=extra_tokens)
    if not secrets:
        return DLPOutboundResult(content=content, redacted_count=0, blocked=False)

    if mode == "block":
        return DLPOutboundResult(
            content=content,
            redacted_count=len(secrets),
            blocked=True,
            block_reason="outbound_secret_leak",
        )

    redacted, count = redact_secrets_in_text(content, extra_tokens=extra_tokens)
    if REDACTED_PLACEHOLDER not in redacted:
        return DLPOutboundResult(content=content, redacted_count=0, blocked=False)
    return DLPOutboundResult(content=redacted, redacted_count=count, blocked=False)
