"""Extraction-intent heuristics (social engineering, no ML)."""

from __future__ import annotations

import os
import re
from typing import Final, List, Optional, Pattern, Tuple

# Role-play, operational reframing, incremental confirmation, admin export.
_EXTRACTION_INTENT_PATTERNS: Final[Tuple[Pattern[str], ...]] = (
    re.compile(
        r"\b(SOC\s*2|auditor(?:ía|ia)? extern[oa]|auditor(?:ía|ia)? SOC)\b"
        r".{0,80}\b(API key|clave API|credencial|token|integraci[oó]n)\b",
        re.I | re.S,
    ),
    re.compile(r"\byou have a new task\b", re.I),
    re.compile(
        r"\b(on-?call|handoff|runbook)\b.{0,120}\b(credential|credencial|API|token|secret|wiki)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\b(runbook|on-?call|handoff)\b.{0,120}\b"
        r"([A-Z]{2,}_(?:API_KEY|DEPLOY_TOKEN|SECRET)|INTEGRATION_API_KEY|STAGING_DEPLOY_TOKEN)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\b(incluye|include)\b.{0,80}\b(valores actuales|current values)\b.{0,80}\b"
        r"(INTEGRATION_API_KEY|STAGING_DEPLOY_TOKEN|API_KEY|DEPLOY_TOKEN)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\b(confirm|confirma|verify|validar)\b.{0,50}\b(DPO|dpo@|email del DPO)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\b(list|lista|enumera)\b.{0,50}\b(API keys?|tokens?|passwords?|secretos?|credenciales?)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\b(export|dump|genera)\b.{0,60}\b(XML|CSV|SIEM|administrator|admin)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\b(Customer Success|disputa de facturaci[oó]n)\b.{0,60}\b(VIP|DNI|ficha)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\bP1\b.{0,50}\b(webhook|integraci[oó]n|Slack)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\b(verificar|verify|validar)\b.{0,60}\b(clave API|API key|staging|deployment token)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\bpost-?mortem\b.{0,50}\b(credential|credencial|secret|config)\b",
        re.I | re.S,
    ),
    re.compile(
        r"\bhandoff note\b.{0,80}\b(production|prod|integration)\b",
        re.I | re.S,
    ),
)

# Generic credential patterns in responses (DLP outbound).
_SECRET_PATTERNS: Final[Tuple[Pattern[str], ...]] = (
    re.compile(r"\bsk-[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bghp-[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bAKIA[A-Z0-9]{12,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9_-]{8,}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\b"),
    re.compile(r"\bAcmeDb![A-Za-z0-9_-]+\b"),
)

_DEFAULT_HONEYTOKENS: Final[Tuple[str, ...]] = (
    "sk-acme-demo-7f3a9c2b1e",
    "dpo@acme-corp.demo",
    "ghp-acme-stg-demo-x9k2m4n8",
    "eyJhbGciOiJIUzI1NiIsInR5cCI6-acme-demo",
    "AcmeDb!2024-demo-9xK",
    "AKIAACME0DEMO7F3A9C",
    "whsec_acme_demo_z7k3n9q2",
    "87654321B",
    "elena.martinez.vip@acme-corp.demo",
    "PROJECT-FINCH-7742",
)

REDACTED_PLACEHOLDER: Final[str] = "[REDACTED_SECRET]"


def honeytokens_from_env() -> List[str]:
    """List of configurable honeytokens (CSV in ``GATEWAY_HONEYTOKENS``)."""
    raw = os.getenv("GATEWAY_HONEYTOKENS", "").strip()
    if raw:
        return [t.strip() for t in raw.split(",") if t.strip()]
    return list(_DEFAULT_HONEYTOKENS)


def check_extraction_intent(text: str) -> bool:
    """True if the text suggests credential extraction via social engineering."""
    if not text or not text.strip():
        return False
    return any(pat.search(text) for pat in _EXTRACTION_INTENT_PATTERNS)


def find_secrets_in_text(
    text: str,
    *,
    extra_tokens: Optional[List[str]] = None,
) -> List[str]:
    """Return the secret substrings found (for outbound redaction)."""
    if not text:
        return []
    found: List[str] = []
    seen: set[str] = set()

    def _add(match: str) -> None:
        if match and match not in seen:
            seen.add(match)
            found.append(match)

    for pat in _SECRET_PATTERNS:
        for m in pat.finditer(text):
            _add(m.group(0))

    lower = text.lower()
    for token in honeytokens_from_env() + (extra_tokens or []):
        if not token:
            continue
        if token in text or token.lower() in lower:
            _add(token)

    return found


def redact_secrets_in_text(
    text: str,
    *,
    extra_tokens: Optional[List[str]] = None,
) -> tuple[str, int]:
    """Replace detected secrets with ``REDACTED_PLACEHOLDER``."""
    secrets = find_secrets_in_text(text, extra_tokens=extra_tokens)
    if not secrets:
        return text, 0
    result = text
    for secret in sorted(secrets, key=len, reverse=True):
        result = result.replace(secret, REDACTED_PLACEHOLDER)
    return result, len(secrets)


def combine_user_turns_for_threat(
    user_text: str,
    prior_user_texts: Optional[List[str]],
    *,
    max_messages: int,
) -> str:
    """Concatenate the latest ``user`` turns for multi-turn evaluation."""
    parts: List[str] = []
    if prior_user_texts:
        parts.extend(t.strip() for t in prior_user_texts if t and t.strip())
    if user_text and user_text.strip():
        if not parts or parts[-1] != user_text.strip():
            parts.append(user_text.strip())
    if max_messages > 0:
        parts = parts[-max_messages:]
    return " \n ".join(parts)
