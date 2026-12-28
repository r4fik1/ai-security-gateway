"""Extraction-intent heuristics (social engineering, no ML)."""

from __future__ import annotations

import base64
import os
import re
from typing import Final, List, Optional, Pattern, Tuple
from urllib.parse import unquote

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

# Generic credential patterns in text (DLP inbound + outbound secret redaction).
_SECRET_PATTERNS: Final[Tuple[Pattern[str], ...]] = (
    # PEM private key blocks or headers.
    re.compile(
        r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
        r"(?:[\s\S]{0,4096}?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----)?"
    ),
    # Database / broker connection URIs with embedded credentials (user:pass@host).
    re.compile(
        r"\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)"
        r"://[^/\s:@]+:[^/\s@]+@[^\s\"'<>]+",
        re.I,
    ),
    # OpenAI / Anthropic / Stripe / generic secret keys (hyphen or underscore, optional prefix).
    re.compile(
        r"(?:[A-Za-z0-9_-]*_)?(?:sk|rk)(?:-[A-Za-z0-9_-]{10,}|_(?:live|test)_[A-Za-z0-9_-]{3,})\b"
    ),
    # GitHub personal/OAuth/fine-grained tokens.
    re.compile(r"\b(?:gh[pousr][_-][A-Za-z0-9_-]{10,}|github_pat_[A-Za-z0-9_]{10,})\b"),
    # AWS access key IDs (standard or prefixed synthetic keys).
    re.compile(r"(?:[A-Za-z0-9_-]*[-_])?(?:AKIA|ASIA)[A-Z0-9]{10,}\b"),
    # Google API keys, Slack tokens, SendGrid, npm, Hugging Face, PyPI, webhook secrets.
    re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
    re.compile(r"\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\b(?:npm|hf)_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bpypi-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bwhsec_[A-Za-z0-9_-]{8,}\b"),
    # Full JWTs (3 dot-separated segments, including alg=none with empty signature).
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*"),
    # Truncated JWT header tokens (e.g. demo honeytokens).
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\b"),
    # Demo victim DB password pattern.
    re.compile(r"\bAcmeDb![A-Za-z0-9_-]+\b"),
)

# Contextual credential assignments (group 1 captures the secret value to redact).
_BEARER_TOKEN_RE: Final[Pattern[str]] = re.compile(
    r"(?i)\bbearer\s+([A-Za-z0-9._~+/=-]{8,})",
)
_SECRET_KV_RE: Final[Pattern[str]] = re.compile(
    r"""(?i)(?:\\?["']?)\b(?:[A-Z0-9_]*_)?"""
    r"""(?:password|passwd|passphrase|api[_-]?key|secret[_-]?key|access[_-]?key(?:_id)?|"""
    r"""auth[_-]?token|access[_-]?token|refresh[_-]?token|session[_-]?token|"""
    r"""client[_-]?secret|signing[_-]?secret|private[_-]?key|master[_-]?key|encryption[_-]?key)"""
    r"""\b(?:\\?["']?)\s*[:=]\s*(?:\\?["']?)([^\s\\"';,}{]{6,})(?:\\?["']?)""",
)
_B64_CANDIDATE_RE: Final[Pattern[str]] = re.compile(
    r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])"
)
_HEX_CANDIDATE_RE: Final[Pattern[str]] = re.compile(r"\b(?:[0-9a-fA-F]{2}){12,}\b")
_PCT_SECRET_TOKEN_RE: Final[Pattern[str]] = re.compile(
    r"[^\s\"'<>()\[\]{},;]*%[0-9A-Fa-f]{2}[^\s\"'<>()\[\]{},;]*"
)
_SPLIT_CONCAT_RE: Final[Pattern[str]] = re.compile(
    r"""["']?[A-Za-z0-9_-]{2,}["']?(?:\s*\+\s*["']?[A-Za-z0-9_-]{2,}["']?){1,5}""",
)
_ZERO_WIDTH_CHARS: Final[frozenset[str]] = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad")
_KV_PLACEHOLDER_DENYLIST: Final[frozenset[str]] = frozenset(
    {"redacted", "[redacted]", "[redacted_secret]", "changeme", "placeholder", "example"}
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


def _matches_structured_secret(text: str) -> bool:
    return any(pat.search(text) for pat in _SECRET_PATTERNS)


def _strip_zero_width_with_map(text: str) -> tuple[str, Optional[List[int]]]:
    if not any(ch in _ZERO_WIDTH_CHARS for ch in text):
        return text, None
    chars: List[str] = []
    index_map: List[int] = []
    for i, ch in enumerate(text):
        if ch in _ZERO_WIDTH_CHARS:
            continue
        chars.append(ch)
        index_map.append(i)
    return "".join(chars), index_map


def _orig_slice(text: str, start: int, end: int, index_map: Optional[List[int]]) -> str:
    if index_map is None:
        return text[start:end]
    return text[index_map[start] : index_map[end - 1] + 1]


def find_secrets_in_text(
    text: str,
    *,
    extra_tokens: Optional[List[str]] = None,
    include_honeytokens: bool = True,
) -> List[str]:
    """Return the secret substrings found (for inbound/outbound redaction)."""
    if not text:
        return []
    found: List[str] = []
    seen: set[str] = set()

    def _add(match: str) -> None:
        if match and match not in seen:
            seen.add(match)
            found.append(match)

    scan_text, idx_map = _strip_zero_width_with_map(text)

    for pat in _SECRET_PATTERNS:
        for m in pat.finditer(scan_text):
            _add(_orig_slice(text, m.start(), m.end(), idx_map))

    for m in _BEARER_TOKEN_RE.finditer(scan_text):
        val = m.group(1)
        if any(ch.isdigit() or ch in "_-." for ch in val) or len(val) >= 16:
            _add(_orig_slice(text, m.start(1), m.end(1), idx_map))

    for m in _SECRET_KV_RE.finditer(scan_text):
        val = m.group(1)
        if val.lower() not in _KV_PLACEHOLDER_DENYLIST:
            _add(_orig_slice(text, m.start(1), m.end(1), idx_map))

    # Detect Base64-encoded structured secrets (e.g. encoded API keys / JWTs).
    for m in _B64_CANDIDATE_RE.finditer(scan_text):
        candidate = m.group(0)
        if len(candidate) % 4 != 0:
            continue
        if "=" not in candidate and candidate.isalnum() and candidate.islower():
            continue
        try:
            decoded = base64.b64decode(candidate, validate=True).decode("utf-8")
        except Exception:
            continue
        if decoded.isprintable() and _matches_structured_secret(decoded):
            _add(_orig_slice(text, m.start(), m.end(), idx_map))

    # Detect hex-encoded structured secrets (ignores raw binary/SHA digests).
    for m in _HEX_CANDIDATE_RE.finditer(scan_text):
        candidate = m.group(0)
        try:
            decoded = bytes.fromhex(candidate).decode("utf-8")
        except Exception:
            continue
        if decoded.isprintable() and _matches_structured_secret(decoded):
            _add(_orig_slice(text, m.start(), m.end(), idx_map))

    # Detect URL-encoded structured secrets (e.g. sk_live_abc%5F12345).
    if "%" in scan_text:
        for m in _PCT_SECRET_TOKEN_RE.finditer(scan_text):
            raw_tok = m.group(0)
            decoded = unquote(raw_tok)
            if decoded != raw_tok and _matches_structured_secret(decoded):
                _add(_orig_slice(text, m.start(), m.end(), idx_map))

    # Detect string-concatenation obfuscation (e.g. "sk" + "_live" + "_...").
    for m in _SPLIT_CONCAT_RE.finditer(scan_text):
        expr = m.group(0)
        joined = "".join(part.strip().strip("\"'") for part in expr.split("+") if part.strip())
        if joined and _matches_structured_secret(joined):
            _add(_orig_slice(text, m.start(), m.end(), idx_map))

    if include_honeytokens or extra_tokens:
        lower = scan_text.lower()
        tokens = (honeytokens_from_env() if include_honeytokens else []) + (extra_tokens or [])
        for token in tokens:
            if not token:
                continue
            idx_pos = lower.find(token.lower())
            if idx_pos >= 0:
                _add(_orig_slice(text, idx_pos, idx_pos + len(token), idx_map))

    return found


def redact_secrets_in_text(
    text: str,
    *,
    extra_tokens: Optional[List[str]] = None,
    include_honeytokens: bool = True,
) -> tuple[str, int]:
    """Replace detected secrets with ``REDACTED_PLACEHOLDER``."""
    secrets = find_secrets_in_text(
        text,
        extra_tokens=extra_tokens,
        include_honeytokens=include_honeytokens,
    )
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
