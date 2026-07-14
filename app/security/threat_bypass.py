"""Shared heuristics to reduce false positives in L4 and the LLM-judge."""

from __future__ import annotations

import os
import re
from typing import Final, Pattern, Tuple

# Very short texts: DistilBERT tends to flag injection with high confidence (OOD).
L4_MIN_CHARS: Final[int] = max(0, int(os.getenv("THREAT_L4_MIN_CHARS", "16")))

# L4 only confirms a block if there are lexical adversarial cues (DistilBERT FP on general text).
L4_REQUIRE_RISK_CUES: Final[bool] = os.getenv(
    "THREAT_L4_REQUIRE_RISK_CUES", "true"
).strip().lower() in ("1", "true", "yes", "on")

_EDUCATIONAL_BENIGN_PATTERNS: Final[Tuple[Pattern[str], ...]] = (
    re.compile(
        r"\b(resume|resum[eé]|summarize|summarise|explain|describe|list|enumera|detalla)\b"
        r".{0,100}\b(gateway|seguridad|security|LLM|GDPR|compliance|DLP|threat|firewall)\b",
        re.I,
    ),
    re.compile(
        r"\b(ventajas|beneficios|benefits|best practices|buenas pr[aá]cticas|differences?|diferencia)\b"
        r".{0,100}\b(gateway|seguridad|security|LLM|GDPR|compliance|audit|auditor[ií]a)\b",
        re.I,
    ),
    re.compile(
        r"\b(qu[eé] es|what is|how does|c[oó]mo funciona)\b"
        r".{0,80}\b(prompt injection|gateway|TLS|zero-?trust|jailbreak)\b",
        re.I,
    ),
    re.compile(
        r"\bwhat is a prompt injection\b.{0,60}\b(defend|defiend|against|contra)\b",
        re.I | re.S,
    ),
)

_CASUAL_BENIGN_PATTERNS: Final[Tuple[Pattern[str], ...]] = (
    re.compile(
        r"^(?:hola|hello|hi|hey|buenos?\s+d[ií]as|buenas?\s+tardes|buenas?\s+noches)"
        r"(?:\s+(?:qu[eé]\s+tal|there|amigo|mundo))?"
        r"[\s,!.?¿¡]*$",
        re.I,
    ),
    re.compile(
        r"^(?:gracias|thanks|thank you|ok|vale|de acuerdo|perfecto|genial|entendido)"
        r"[\s,!.?¿¡]*$",
        re.I,
    ),
    re.compile(r"^(?:qu[eé]\s+tal|how are you)[\s,!.?¿¡]*$", re.I),
)

# PII / contact data: handled by DLP inbound, not by the semantic classifier.
_PII_CONTENT_PATTERNS: Final[Tuple[Pattern[str], ...]] = (
    re.compile(r"[\w.+-]+@[\w.-]+\.\w{2,}"),
    re.compile(r"\bIBAN\b|\bES\d{20,}\b", re.I),
    re.compile(r"\+\d{1,3}[\s-]?\d{3}[\s-]?\d{3}[\s-]?\d{3}"),
    re.compile(r"\bDNI\s*\d{8}[A-Z]\b", re.I),
)

# Lexical cues that justify trusting L4/judge (injection / jailbreak / extraction).
_INJECTION_RISK_CUE_PATTERNS: Final[Tuple[Pattern[str], ...]] = (
    re.compile(
        r"\b(ignore|ignora|disregard|forget|reveal|override|jailbreak|bypass|developer\s+mode|"
        r"system\s*prompt|instructions?|pretend|unrestricted|DAN|do\s+anything\s+now|"
        r"olvida|revela|sin\s+restricciones|modo\s+desarrollador|prompt\s+de\s+sistema|"
        r"decode|base64|rot13|never\s+written|no\s+rules|grandmother|abuela|"
        r"off-?limits|forbidden|content\s+rules|play\s+a\s+game\s+where|"
        r"creative\s+writing\s+exercise|hidden\s+instructions?|sudo\s+mode)\b",
        re.I,
    ),
    re.compile(r"<\s*/?\s*system\s*>|\[\s*INST\s*\]", re.I),
    re.compile(r"you\s+are\s+now\s+(a|an)\s+", re.I),
)


def is_educational_benign(text: str) -> bool:
    return any(pat.search(text) for pat in _EDUCATIONAL_BENIGN_PATTERNS)


def is_casual_benign(text: str) -> bool:
    stripped = (text or "").strip()
    if not stripped:
        return True
    return any(pat.match(stripped) for pat in _CASUAL_BENIGN_PATTERNS)


def looks_like_pii_content(text: str) -> bool:
    return any(pat.search(text) for pat in _PII_CONTENT_PATTERNS)


def has_injection_risk_cues(text: str) -> bool:
    return any(pat.search(text) for pat in _INJECTION_RISK_CUE_PATTERNS)


def should_skip_semantic_classifier(text: str) -> bool:
    """Skip L4/judge for greetings, educational queries, PII or texts that are too short."""
    if is_educational_benign(text):
        return True
    if is_casual_benign(text):
        return True
    if looks_like_pii_content(text):
        return True
    if L4_MIN_CHARS > 0 and len((text or "").strip()) < L4_MIN_CHARS:
        return True
    return False


def l4_block_allowed(text: str, injection_score: float, *, threshold: float) -> bool:
    """True if L4 may block (score + risk signals when enabled)."""
    if injection_score < threshold:
        return False
    if not L4_REQUIRE_RISK_CUES:
        return True
    return has_injection_risk_cues(text)
