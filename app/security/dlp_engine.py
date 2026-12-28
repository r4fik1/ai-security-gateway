"""
Privacy Engine (DLP inbound) — PII detection and masking.

Uses Spacy NER (``en_core_web_sm`` + ``es_core_news_sm``) for person entities
and regular expressions for email, IBAN, phone, card and DNI. The NER models
run in parallel and their entities are merged (deduplicated by overlap),
covering names in both English and Spanish. The model list is configurable via
``DLP_SPACY_MODELS``. The ``<TYPE_n>`` placeholders are reversible through a
per-request ``token_map``.

Why: keeping the ``messages + token_map`` signature allows plugging in
reversible NER without rewriting the LiteLLM router.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from typing import Any, Dict, List, NamedTuple, Optional, Tuple
from urllib.parse import unquote

from app.security.extraction_patterns import redact_secrets_in_text

logger = logging.getLogger(__name__)

# --- PII regex (complement NER) ---
_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b",
)
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
)
# IBAN (ISO 13616): 2-letter country code + 2 check digits + alphanumeric BBAN.
# Uppercase-only BBAN avoids swallowing trailing lowercase prose words.
_IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]){11,30}\b")
_PHONE_RE = re.compile(
    r"(?<![\w.-])(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{2,4}\)?[-.\s]?)?\d{3,4}[-.\s]?\d{3,4}(?:[-.\s]?\d{2,4})?(?![\w-]|\.\d)",
)
_IPV4_LIKE_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
# Credit card: 13-19 digits with optional ASCII/Unicode whitespace or hyphen separators (Luhn).
_CREDIT_CARD_RE = re.compile(r"(?<![\w.-])\d(?:[\s-]?\d){12,18}(?![\w-]|\.\d)")
# Spanish DNI: 8 digits + check letter.
_DNI_RE = re.compile(r"\b\d{8}[A-HJ-NP-TV-Za-hj-np-tv-z]\b")
_DNI_LETTERS = "TRWAGMYFPDXBNJZSQVHLCKE"
# US Social Security Number (formatted AAA-GG-SSSS; excludes all-zero placeholders and UUIDs).
_SSN_RE = re.compile(r"(?<![\w.-])\d{3}-\d{2}-\d{4}(?![\w-]|\.\d)")

# Non-NER spaCy components excluded at load time to cut cold-start latency and RAM.
_SPACY_EXCLUDE_COMPONENTS = [
    "tagger",
    "parser",
    "attribute_ruler",
    "lemmatizer",
    "morphologizer",
    "senter",
]

# Zero-width / invisible characters commonly used to evade regex DLP.
_ZERO_WIDTH_CHARS = frozenset("\u200b\u200c\u200d\u2060\ufeff\u00ad")
_PCT_ENCODED_TOKEN_RE = re.compile(r"[^\s\"'<>()\[\]{},;]*%[0-9A-Fa-f]{2}[^\s\"'<>()\[\]{},;]*")

# 1-to-1 Cyrillic/Greek confusable mapping for homoglyph-obfuscated PII (preserves indices).
_CONFUSABLE_MAP = str.maketrans(
    {
        "\u0430": "a",  # Cyrillic a
        "\u0435": "e",  # Cyrillic ie
        "\u043e": "o",  # Cyrillic o
        "\u0440": "p",  # Cyrillic er
        "\u0441": "c",  # Cyrillic es
        "\u0443": "y",  # Cyrillic u
        "\u0445": "x",  # Cyrillic ha
        "\u0456": "i",  # Cyrillic byelorussian-ukrainian i
        "\u0458": "j",  # Cyrillic je
        "\u0455": "s",  # Cyrillic dze
        "\u0410": "A",  # Cyrillic A
        "\u0412": "B",  # Cyrillic Ve
        "\u0415": "E",  # Cyrillic Ie
        "\u041a": "K",  # Cyrillic Ka
        "\u041c": "M",  # Cyrillic Em
        "\u041d": "H",  # Cyrillic En
        "\u041e": "O",  # Cyrillic O
        "\u0420": "P",  # Cyrillic Er
        "\u0421": "C",  # Cyrillic Es
        "\u0422": "T",  # Cyrillic Te
        "\u0425": "X",  # Cyrillic Ha
        "\u03b1": "a",  # Greek alpha
        "\u03b5": "e",  # Greek epsilon
        "\u03bf": "o",  # Greek omicron
        "\u03c1": "p",  # Greek rho
        "\u0391": "A",  # Greek Alpha
        "\u0395": "E",  # Greek Epsilon
        "\u039f": "O",  # Greek Omicron
    }
)

# Spacy NER models to use (CSV via environment). Default English + Spanish to
# cover names in both languages; unavailable models are skipped.
DLP_SPACY_MODELS = [
    m.strip()
    for m in os.getenv("DLP_SPACY_MODELS", "en_core_web_sm,es_core_news_sm").split(",")
    if m.strip()
]

_NLP_MODELS: Optional[List[Any]] = None


def _luhn_valid(digits: str) -> bool:
    """Validate a number with the Luhn algorithm (credit cards)."""
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = ord(ch) - 48
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _dni_valid(value: str) -> bool:
    """Validate the check digit of a Spanish DNI."""
    number = int(value[:8])
    return value[8].upper() == _DNI_LETTERS[number % 23]


class _Span(NamedTuple):
    start: int
    end: int
    label: str
    text: str


@dataclass
class DLPInboundResult:
    """DLP output before forwarding to the provider."""

    messages: List[Dict[str, Any]]
    """Messages ready for ``litellm`` (possibly obfuscated)."""

    token_map: Dict[str, str] = field(default_factory=dict)
    """
    Mapping ``<TYPE_n>`` → original value.

    Kept **per request** (not global) to avoid leaks across sessions.
    """

    secrets_redacted_count: int = 0
    """Count of non-reversible credentials/secrets redacted inbound before forwarding."""


def _last_user_message_index(messages: List[Dict[str, Any]]) -> int:
    """Index of the last ``user`` message, or ``-1`` if none."""
    for i in range(len(messages) - 1, -1, -1):
        if messages[i].get("role") == "user":
            return i
    return -1


def _load_spacy_models() -> List[Any]:
    """
    Lazy loading of the configured Spacy models (English + Spanish).

    Models that are not installed are skipped with a warning. If none load,
    ``RuntimeError`` is raised.
    """
    global _NLP_MODELS
    if _NLP_MODELS is not None:
        return _NLP_MODELS
    try:
        import spacy
    except ImportError as exc:
        raise RuntimeError("spacy is not installed; run: pip install -r requirements.txt") from exc

    models: List[Any] = []
    for name in DLP_SPACY_MODELS:
        try:
            models.append(spacy.load(name, exclude=_SPACY_EXCLUDE_COMPONENTS))
        except OSError:
            logger.warning(
                "Spacy model '%s' not found; skipping. Install it with: "
                "python -m spacy download %s",
                name,
                name,
            )
    if not models:
        raise RuntimeError(
            "Could not load any Spacy model from "
            f"{DLP_SPACY_MODELS}. Run, e.g.:\n"
            "  python -m spacy download en_core_web_sm"
        )
    _NLP_MODELS = models
    return _NLP_MODELS


def warmup_dlp_models() -> None:
    """Preload Spacy models (avoids cold start on the first DLP request)."""
    _load_spacy_models()


def _overlaps_any(start: int, end: int, ranges: List[Tuple[int, int]]) -> bool:
    return any(not (end <= r_start or start >= r_end) for r_start, r_end in ranges)


def _strip_zero_width_with_map(text: str) -> Tuple[str, Optional[List[int]]]:
    """Strip invisible zero-width chars while preserving exact original char indices."""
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


def _map_span(start: int, end: int, index_map: Optional[List[int]]) -> Tuple[int, int]:
    if index_map is None:
        return start, end
    return index_map[start], index_map[end - 1] + 1


def _find_regex_spans(text: str) -> List[_Span]:
    spans: List[_Span] = []
    scan_text, idx_map = _strip_zero_width_with_map(text)
    uuid_ranges = [(m.start(), m.end()) for m in _UUID_RE.finditer(scan_text)]
    skeleton = scan_text.translate(_CONFUSABLE_MAP)

    # Credit card, DNI, and US SSN first (with validation) to prioritize over phone.
    for match in _CREDIT_CARD_RE.finditer(scan_text):
        if _overlaps_any(match.start(), match.end(), uuid_ranges):
            continue
        digits = re.sub(r"[\s-]", "", match.group(0))
        if (
            13 <= len(digits) <= 19
            and digits[0] in "23456"
            and len(set(digits)) > 1
            and _luhn_valid(digits)
        ):
            o_start, o_end = _map_span(match.start(), match.end(), idx_map)
            spans.append(_Span(o_start, o_end, "CREDIT_CARD", text[o_start:o_end]))
    for match in _DNI_RE.finditer(scan_text):
        if _overlaps_any(match.start(), match.end(), uuid_ranges):
            continue
        if _dni_valid(match.group(0)):
            o_start, o_end = _map_span(match.start(), match.end(), idx_map)
            spans.append(_Span(o_start, o_end, "DNI", text[o_start:o_end]))
    for match in _SSN_RE.finditer(scan_text):
        if _overlaps_any(match.start(), match.end(), uuid_ranges):
            continue
        digits = match.group(0).replace("-", "")
        if len(set(digits)) > 1:
            o_start, o_end = _map_span(match.start(), match.end(), idx_map)
            spans.append(_Span(o_start, o_end, "SSN", text[o_start:o_end]))

    # Emails (run on confusable skeleton to catch homoglyph-obfuscated emails).
    for match in _EMAIL_RE.finditer(skeleton):
        o_start, o_end = _map_span(match.start(), match.end(), idx_map)
        spans.append(_Span(o_start, o_end, "EMAIL", text[o_start:o_end]))

    # IBAN (supports alphanumeric BBANs like GB/FR/NL as well as numeric ES/DE).
    for match in _IBAN_RE.finditer(skeleton):
        compact = match.group(0).replace(" ", "")
        bban = compact[4:]
        if 15 <= len(compact) <= 34 and sum(ch.isdigit() for ch in bban) >= 6:
            o_start, o_end = _map_span(match.start(), match.end(), idx_map)
            spans.append(_Span(o_start, o_end, "IBAN", text[o_start:o_end]))

    # Phone numbers (exclude UUIDs, IPv4 quads, bare timestamps, and all-zero placeholders).
    for match in _PHONE_RE.finditer(scan_text):
        if _overlaps_any(match.start(), match.end(), uuid_ranges):
            continue
        raw_val = match.group(0)
        if _IPV4_LIKE_RE.match(raw_val):
            continue
        if not any(ch in raw_val for ch in "+()- \u00a0\u2009\u202f"):
            # Skip bare unformatted digit runs (e.g. Unix epoch timestamps) and dot-only versions.
            if not re.match(r"^\d{3}\.\d{3}\.\d{4}$", raw_val):
                continue
        digits = re.sub(r"\D", "", raw_val)
        if not (8 <= len(digits) <= 15) or len(set(digits)) <= 1:
            continue
        o_start, o_end = _map_span(match.start(), match.end(), idx_map)
        spans.append(_Span(o_start, o_end, "PHONE", text[o_start:o_end]))

    # URL-encoded PII (e.g. alice%40corp.example, 123%2D45%2D6789).
    if "%" in text:
        for match in _PCT_ENCODED_TOKEN_RE.finditer(text):
            raw_tok = match.group(0)
            decoded = unquote(raw_tok)
            if decoded == raw_tok:
                continue
            dec_skel = decoded.translate(_CONFUSABLE_MAP)
            if _EMAIL_RE.search(dec_skel):
                spans.append(_Span(match.start(), match.end(), "EMAIL", raw_tok))
            elif _SSN_RE.search(decoded) and len(set(re.sub(r"\D", "", decoded))) > 1:
                spans.append(_Span(match.start(), match.end(), "SSN", raw_tok))
            elif _IBAN_RE.search(dec_skel):
                m_iban = _IBAN_RE.search(dec_skel)
                assert m_iban is not None
                compact = m_iban.group(0).replace(" ", "")
                if 15 <= len(compact) <= 34 and sum(ch.isdigit() for ch in compact[4:]) >= 6:
                    spans.append(_Span(match.start(), match.end(), "IBAN", raw_tok))
    return spans


# Connectors/articles that the NER (English model) sometimes includes at the
# start of a PERSON entity in Spanish texts; they are trimmed to clean the span.
_LEADING_STOPWORDS = {"de", "del", "al", "la", "el", "los", "las", "the", "to", "a", "y"}
# Tokens the English NER confuses with PERSON in financial-domain texts.
_PERSON_DENYLIST = {"IBAN", "DNI", "NIF", "BIC", "SWIFT", "API", "PIN"}

# Normalize the model-specific Spacy labels to a shared canonical set
# (es: PER/LOC/ORG/MISC; en: PERSON/GPE/LOC/ORG/DATE/...).
_NER_LABEL_CANON = {
    "PERSON": "PERSON",
    "PER": "PERSON",
    "ORG": "ORG",
    "LOC": "LOC",
    "GPE": "LOC",
    "FAC": "LOC",
    "DATE": "DATE",
    "MISC": "MISC",
}

# Canonical labels that DLP masks (CSV via environment). Default only PERSON to
# preserve the previous behavior; extensible to ORG, LOC, DATE...
DLP_NER_LABELS = {
    lbl.strip().upper() for lbl in os.getenv("DLP_NER_LABELS", "PERSON").split(",") if lbl.strip()
}

# Bilingual NER fails on mixed sentences ("Contact María López at …"); regex complement.
_CONTACT_PERSON_RE = re.compile(
    r"(?:(?:Contact|Contacta)(?:\s+a)?|Reach)\s+"
    r"([A-ZÁÉÍÓÚÑÜ][a-záéíóúñü]+(?:\s+[A-ZÁÉÍÓÚÑÜ][a-záéíóúñü]+)+)"
    r"(?=\s+(?:at|en|@|for|para|email|tel[eé]fono)|\s*[:,|])",
    re.IGNORECASE,
)


def _find_contact_person_spans(text: str, labels: Optional[set] = None) -> List[_Span]:
    """Detect names after contact verbs when Spacy does not tag PERSON."""
    active_labels = DLP_NER_LABELS if labels is None else labels
    if "PERSON" not in active_labels:
        return []
    spans: List[_Span] = []
    for match in _CONTACT_PERSON_RE.finditer(text):
        name = match.group(1).strip()
        if not name or name.upper() in _PERSON_DENYLIST:
            continue
        start = match.start(1)
        spans.append(_Span(start, start + len(name), "PERSON", name))
    return spans


def _spacy_ents_to_spans(nlp: Any, text: str, active_labels: set) -> List[_Span]:
    spans: List[_Span] = []
    doc = nlp(text)
    for ent in doc.ents:
        canon = _NER_LABEL_CANON.get(ent.label_)
        if canon is None or canon not in active_labels:
            continue
        start = ent.start_char
        ent_text = ent.text
        if canon == "PERSON":
            while True:
                first, sep, rest = ent_text.partition(" ")
                if sep and first.lower() in _LEADING_STOPWORDS:
                    start += len(first) + 1
                    ent_text = rest
                else:
                    break
            if (
                not ent_text
                or ent_text.islower()
                or ent_text.upper() in _PERSON_DENYLIST
                or any(ch.isdigit() or ch in "=_/@:" for ch in ent_text)
            ):
                continue
        if ent_text:
            spans.append(_Span(start, start + len(ent_text), canon, ent_text))
    return spans


def _find_ner_spans(text: str, labels: Optional[set] = None) -> List[_Span]:
    active_labels = DLP_NER_LABELS if labels is None else labels
    models = _load_spacy_models()
    if len(models) == 1:
        return _spacy_ents_to_spans(models[0], text, active_labels)

    spans: List[_Span] = []
    workers = min(len(models), 4)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = [pool.submit(_spacy_ents_to_spans, nlp, text, active_labels) for nlp in models]
        for future in futures:
            spans.extend(future.result())
    return spans


def _select_non_overlapping(spans: List[_Span]) -> List[_Span]:
    """Select non-overlapping spans; prioritize the longest ones."""
    if not spans:
        return []
    ordered = sorted(spans, key=lambda s: (-(s.end - s.start), s.start))
    selected: List[_Span] = []
    for span in ordered:
        if any(not (span.end <= other.start or span.start >= other.end) for other in selected):
            continue
        selected.append(span)
    return sorted(selected, key=lambda s: s.start)


def _mask_pii_with_state(
    text: str,
    *,
    ner_labels: Optional[set] = None,
    token_map: Optional[Dict[str, str]] = None,
    value_to_token: Optional[Dict[Tuple[str, str], str]] = None,
    counters: Optional[Dict[str, int]] = None,
) -> Tuple[str, Dict[str, str]]:
    """Detect PII and replace with reversible ``<TYPE_n>`` tokens, reusing state across turns."""
    spans = (
        _find_regex_spans(text)
        + _find_contact_person_spans(text, ner_labels)
        + _find_ner_spans(text, ner_labels)
    )
    selected = _select_non_overlapping(spans)
    tmap = token_map if token_map is not None else {}
    v2t = value_to_token if value_to_token is not None else {}
    cnts = counters if counters is not None else {}
    if not selected:
        return text, tmap

    replacements: List[Tuple[int, int, str]] = []
    for span in selected:
        key = (span.label, span.text)
        token = v2t.get(key)
        if token is None:
            cnts[span.label] = cnts.get(span.label, 0) + 1
            token = f"<{span.label}_{cnts[span.label]}>"
            v2t[key] = token
            tmap[token] = span.text
        replacements.append((span.start, span.end, token))

    result = text
    for start, end, token in reversed(replacements):
        result = result[:start] + token + result[end:]
    return result, tmap


def _mask_pii(text: str, ner_labels: Optional[set] = None) -> Tuple[str, Dict[str, str]]:
    """
    Detect PII and return masked text + reversible map.

    Args:
        text: Input text.
        ner_labels: Override for NER labels (header); ``None`` uses the config.

    Returns:
        Pair ``(obfuscated_text, token_map)``.
    """
    return _mask_pii_with_state(text, ner_labels=ner_labels)


def mask_pii(text: str, ner_labels: Optional[set] = None) -> Tuple[str, Dict[str, str]]:
    """Public wrapper around ``_mask_pii`` for standalone DLP / evaluation adapters."""
    return _mask_pii(text, ner_labels=ner_labels)


def sanitize_text(
    text: str,
    ner_labels: Optional[set] = None,
    *,
    include_honeytokens: bool = False,
) -> Tuple[str, Dict[str, str], int]:
    """Mask reversible PII and permanently redact detected secrets in ``text``."""
    masked, token_map = _mask_pii(text, ner_labels=ner_labels)
    redacted, secret_count = redact_secrets_in_text(
        masked,
        include_honeytokens=include_honeytokens,
    )
    return redacted, token_map, secret_count


def _apply_dlp_to_messages_sync(
    msgs: List[Dict[str, Any]],
    ner_labels: Optional[set],
) -> DLPInboundResult:
    """Mask PII and redact secrets across all ``user`` and ``assistant`` turns."""
    token_map: Dict[str, str] = {}
    value_to_token: Dict[Tuple[str, str], str] = {}
    counters: Dict[str, int] = {}
    total_secrets = 0

    for idx, msg in enumerate(msgs):
        if msg.get("role") not in ("user", "assistant"):
            continue
        raw = msg.get("content")
        if not isinstance(raw, str) or not raw.strip():
            continue
        masked, _ = _mask_pii_with_state(
            raw,
            ner_labels=ner_labels,
            token_map=token_map,
            value_to_token=value_to_token,
            counters=counters,
        )
        redacted, secret_count = redact_secrets_in_text(
            masked,
            include_honeytokens=False,
        )
        total_secrets += secret_count
        if redacted != raw:
            msgs[idx] = {**msg, "content": redacted}

    return DLPInboundResult(
        messages=msgs,
        token_map=token_map,
        secrets_redacted_count=total_secrets,
    )


async def apply_dlp_inbound(
    messages: List[Dict[str, Any]],
    *,
    enabled: bool,
    ner_labels: Optional[set] = None,
) -> DLPInboundResult:
    """
    Apply DLP policies over the conversation history (inbound).

    Masks PII (reversibly, sharing consistent ``<TYPE_n>`` tokens across turns)
    and redacts credentials/secrets across all ``user`` and ``assistant``
    messages so prior turns cannot leak private data upstream.

    Args:
        messages: Messages already passed through Threat (sanitized text in the
            last ``user`` turn).
        enabled: If ``False``, the content is not altered.
        ner_labels: Override for NER labels (header); ``None`` uses the config.

    Returns:
        Possibly obfuscated messages, the per-request ``token_map`` for
        deanonymize, and the count of redacted inbound secrets.
    """
    if not enabled:
        return DLPInboundResult(messages=list(messages))

    msgs = [dict(m) for m in messages]
    return await asyncio.to_thread(_apply_dlp_to_messages_sync, msgs, ner_labels)


def deanonymize_assistant_content(content: str, token_map: Dict[str, str]) -> str:
    """
    Outbound phase: restore PII in the model response.

    Replaces longer placeholders first to avoid partial collisions.
    Also accepts variants without ``< >`` that some LLMs return (``PHONE_1``).

    Args:
        content: Assistant text as returned by the LLM.
        token_map: Same map generated inbound (per-request).

    Returns:
        Text ready for the corporate client.
    """
    if not token_map:
        return content
    result = content
    for placeholder in sorted(token_map.keys(), key=len, reverse=True):
        original = token_map[placeholder]
        result = result.replace(placeholder, original)
        if placeholder.startswith("<") and placeholder.endswith(">"):
            naked = placeholder[1:-1]
            if naked:
                naked_re = re.compile(rf"(?<![<\w]){re.escape(naked)}(?![>\w])")
                result = naked_re.sub(original, result)
    return result


def deanonymize_token_status(
    content: str, token_map: Dict[str, str]
) -> tuple[list[str], list[str]]:
    """Tokens present in the LLM response vs missed (cannot be restored)."""
    if not token_map:
        return [], []
    applied: list[str] = []
    missed: list[str] = []
    for placeholder in token_map:
        naked = (
            placeholder[1:-1] if placeholder.startswith("<") and placeholder.endswith(">") else ""
        )
        found = placeholder in content or (naked and naked in content)
        if found:
            applied.append(placeholder)
        else:
            missed.append(placeholder)
    return applied, missed


@dataclass(frozen=True)
class DeanonymizeResult:
    """Deanonymize result with token substitution and semantic fallback."""

    content: str
    tokens_restored: List[str] = field(default_factory=list)
    tokens_missed: List[str] = field(default_factory=list)
    slots_restored: List[str] = field(default_factory=list)


class _SlotPattern(NamedTuple):
    label_type: str
    pattern: re.Pattern[str]


# Stops the capture before the next labeled field or end of line/text.
_VALUE_STOP = (
    r"(?=\s+\*{0,2}\s*(?:"
    r"n[uú]mero de tel[eé]fono|tel[eé]fono|"
    r"documento nacional de identidad|dni\/nif|\bdni\b|"
    r"correo electr[oó]nico|e-?mail|"
    r"\biban\b|\bcuenta\b|"
    r"comunicaci[oó]n con|contacto con|\bnombre\b"
    r")\b|\s*$|\n)"
)


def _slot_pattern(label_alternatives: str) -> re.Pattern[str]:
    return re.compile(
        rf"(?is)(\*{{0,2}}\s*(?:{label_alternatives})\s*\*{{0,2}}\s*:?\s*)"
        rf"((?:(?!{_VALUE_STOP}).)+)"
    )


# Fallback for when the LLM does not repeat <EMAIL_1> but does return labeled fields.
_SLOT_PATTERNS: List[_SlotPattern] = [
    _SlotPattern("EMAIL", _slot_pattern(r"correo electr[oó]nico|e-?mail")),
    _SlotPattern("PHONE", _slot_pattern(r"n[uú]mero de tel[eé]fono|tel[eé]fono")),
    _SlotPattern(
        "DNI",
        _slot_pattern(r"documento nacional de identidad\s*\(dni\)|dni\/nif|\bdni\b"),
    ),
    _SlotPattern("PERSON", _slot_pattern(r"contacto con|comunicaci[oó]n con|\bnombre\b")),
    _SlotPattern("IBAN", _slot_pattern(r"\biban\b|\bcuenta\b")),
]


def _token_label_type(token: str) -> str:
    inner = token.strip("<>")
    if "_" in inner:
        return inner.rsplit("_", 1)[0]
    return inner


def _values_for_missed_tokens(token_map: Dict[str, str], missed: List[str]) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for token in missed:
        value = token_map.get(token)
        if not value:
            continue
        out.setdefault(_token_label_type(token), []).append(value)
    return out


def _semantic_slot_deanonymize(
    content: str, token_map: Dict[str, str], missed: List[str]
) -> tuple[str, List[str]]:
    """Restore PII in labeled fields (email, phone, DNI…) when tokens are missing."""
    pending = _values_for_missed_tokens(token_map, missed)
    if not pending:
        return content, []

    restored: List[str] = []
    new_lines: List[str] = []
    for line in content.splitlines():
        updated = line
        for slot in _SLOT_PATTERNS:
            values = pending.get(slot.label_type)
            if not values:
                continue
            while values:
                match = slot.pattern.search(updated)
                if not match:
                    break
                original = values.pop(0)
                updated = updated[: match.start(2)] + original + updated[match.end(2) :]
                restored.append(slot.label_type)
        new_lines.append(updated)
    return "\n".join(new_lines), restored


def deanonymize_assistant_with_fallback(
    content: str, token_map: Dict[str, str]
) -> DeanonymizeResult:
    """
    Two-phase deanonymize: exact placeholders and a fallback by field labels.

    Presidio and similar solutions use the same reversible per-token approach;
    the fallback covers LLMs that paraphrase instead of repeating ``<TYPE_n>``.
    """
    if not token_map:
        return DeanonymizeResult(content=content)

    applied, missed = deanonymize_token_status(content, token_map)
    result = deanonymize_assistant_content(content, token_map)
    slots: List[str] = []
    if missed:
        result, slots = _semantic_slot_deanonymize(result, token_map, missed)
    return DeanonymizeResult(
        content=result,
        tokens_restored=applied,
        tokens_missed=missed,
        slots_restored=slots,
    )


def inject_dlp_token_hint(
    messages: List[Dict[str, Any]], token_map: Dict[str, str]
) -> List[Dict[str, Any]]:
    """Ask the LLM to preserve masked placeholders in the response."""
    if not token_map:
        return messages
    msgs = [dict(m) for m in messages]
    idx = _last_user_message_index(msgs)
    if idx < 0:
        return msgs
    keys = ", ".join(sorted(token_map.keys()))
    suffix = (
        f"\n\n[Gateway DLP] Sensitive data masked as {keys}. "
        "In your response, quote those placeholders exactly when referring to each value."
    )
    msgs[idx] = {**msgs[idx], "content": str(msgs[idx].get("content") or "") + suffix}
    return msgs
