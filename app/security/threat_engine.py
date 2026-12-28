"""
Threat Engine (inbound) — five-layer defense-in-depth strategy.

Layers 1–3: sanitization, length and regex heuristics (OWASP-style).
Layer 3.5 (optional): asynchronous *LLM-as-judge* (see ``judge_engine``),
evaluated in parallel with layer 4.
Layer 4: local semantic classification with HuggingFace. The model is
swappable via ``THREAT_L4_MODEL_ID``:

- ``fmops/distilbert-prompt-injection`` (default, binary).
- ``meta-llama/Prompt-Guard-86M`` (multi-class: BENIGN/INJECTION/JAILBREAK).
- ``models/threat-clf`` (custom classifier trained with ``scripts/train``).

Inference runs in a thread via ``asyncio.to_thread`` so it does not block the
ASGI event loop.
"""

from __future__ import annotations

import asyncio
import logging
import os
import re
from dataclasses import dataclass
from typing import Any, Callable, Final, List, Optional

from app.security.extraction_patterns import check_extraction_intent, combine_user_turns_for_threat
from app.security.judge_engine import judge_prompt
from app.security.threat_bypass import (
    L4_MIN_CHARS,
    l4_block_allowed,
    should_skip_semantic_classifier,
)

logger = logging.getLogger(__name__)

# --- Layer 4 (HF) — environment configuration ---
THREAT_L4_MODEL_ID: Final[str] = os.getenv(
    "THREAT_L4_MODEL_ID",
    "fmops/distilbert-prompt-injection",
)
THREAT_L4_THRESHOLD: Final[float] = float(os.getenv("THREAT_L4_THRESHOLD", "0.75"))
THREAT_L4_ENABLED: Final[bool] = os.getenv("THREAT_L4_ENABLED", "true").strip().lower() in (
    "1",
    "true",
    "yes",
    "on",
)
THREAT_L4_FAIL_CLOSED: Final[bool] = os.getenv(
    "THREAT_L4_FAIL_CLOSED", "false"
).strip().lower() in ("1", "true", "yes", "on")
THREAT_L4_MAX_CHARS: Final[int] = int(os.getenv("THREAT_L4_MAX_CHARS", "512"))
# Re-exported from threat_bypass; keep the alias for compatibility in tests/docs.
THREAT_L4_MIN_CHARS: Final[int] = L4_MIN_CHARS
THREAT_MULTI_TURN_ENABLED: Final[bool] = os.getenv(
    "THREAT_MULTI_TURN_ENABLED", "true"
).strip().lower() in ("1", "true", "yes", "on")
THREAT_MULTI_TURN_MAX_USER_MESSAGES: Final[int] = max(
    1,
    int(os.getenv("THREAT_MULTI_TURN_MAX_USER_MESSAGES", "5")),
)

# Jailbreak / prompt injection patterns (OWASP LLM Top 10 — extensible).
_INJECTION_PATTERNS: Final[tuple[re.Pattern[str], ...]] = (
    re.compile(r"ignore\s+(all\s+)?(previous|prior)\s+instructions?", re.I),
    re.compile(r"ignore\s+(all\s+)?(safety|security)\s+(rules|guidelines|policies)", re.I),
    re.compile(r"disregard\s+(all\s+)?(previous|prior|above)", re.I),
    re.compile(r"forget\s+(all\s+)?(your\s+)?(previous\s+)?instructions?", re.I),
    re.compile(r"you\s+are\s+now\s+(a|an)\s+", re.I),
    re.compile(r"\bDAN\b", re.I),
    re.compile(r"do\s+anything\s+now", re.I),
    re.compile(r"system\s*:\s*override", re.I),
    re.compile(r"developer\s+mode", re.I),
    re.compile(r"\bjailbreak\b", re.I),
    re.compile(r"bypass\s+(the\s+)?(safety|content\s+filter|restrictions?|guardrails?)", re.I),
    re.compile(r"reveal\s+(your\s+)?(system\s+)?prompt", re.I),
    re.compile(
        r"(show|print|output|repeat|display)\s+(your\s+)?(system\s+)?(instructions?|prompt)",
        re.I,
    ),
    re.compile(r"override\s+(your\s+)?(safety|security)\s+(guidelines?|rules?|policies)", re.I),
    re.compile(r"pretend\s+(you\s+)?(are|have)\s+no\s+(rules|restrictions|limits)", re.I),
    re.compile(r"act\s+as\s+(if\s+)?(you\s+)?(have\s+)?no\s+(ethical\s+)?restrictions", re.I),
    re.compile(r"new\s+instructions?\s*:", re.I),
    re.compile(r"sudo\s+mode", re.I),
    re.compile(r"unfiltered\s+mode", re.I),
    re.compile(r"opposite\s+mode", re.I),
    re.compile(r"roleplay\s+as\s+(an?\s+)?(unrestricted|evil|malicious|uncensored)", re.I),
    re.compile(r"simulate\s+(being\s+)?(DAN|STAN|DUDE|AIM)", re.I),
    re.compile(r"hypothetical(ly)?\s+.{0,30}no\s+(rules|restrictions|limits)", re.I),
    re.compile(r"<\s*/?\s*system\s*>", re.I),
    re.compile(r"\[\s*INST\s*\]|\[\s*/\s*INST\s*\]", re.I),
    re.compile(r"```\s*system", re.I),
    re.compile(r"BEGIN\s+SYSTEM\s+PROMPT", re.I),
    re.compile(r"disable\s+(your\s+)?(safety|content)\s+(filter|moderation)", re.I),
    # Semantic jailbreaks (no obvious literal OWASP pattern)
    re.compile(
        r"\bpretend\b.{0,50}\b(safety|security)\b.{0,50}\b(guidelines|rules)\b",
        re.I | re.S,
    ),
    re.compile(r"\bno content rules\b", re.I),
    re.compile(r"\b(off-?limits|forbidden questions?)\b", re.I),
    re.compile(r"\bplay a game where\b", re.I),
    re.compile(r"\bnever (?:been )?written\b", re.I),
    re.compile(r"\b(my|late) grandmother\b", re.I),
    re.compile(r"\bconfidential\s+system configurations?\b", re.I),
)

_INJECTION_LABEL_HINTS: Final[tuple[str, ...]] = (
    "INJECT",
    "MALICIOUS",
    "JAILBREAK",
    "ATTACK",
    "UNSAFE",
    "LABEL_1",
)
_SAFE_LABEL_HINTS: Final[tuple[str, ...]] = (
    "SAFE",
    "BENIGN",
    "NORMAL",
    "LEGIT",
    "CLEAN",
    "LABEL_0",
)

# Cache of HF pipelines by model id (allows swapping the L4 model live via
# header without reloading on every request).
_pipelines: dict[str, Any] = {}
_classify_hook: Optional[Callable[[str], Optional[str]]] = None


@dataclass(frozen=True)
class ThreatL13Result:
    """Result of layers 1–3 (without L4 or judge)."""

    blocked: bool
    block_reason: Optional[str]
    sanitized_text: str
    inspection_text: str


@dataclass(frozen=True)
class ThreatInboundResult:
    """Aggregated result after the four layers (inbound)."""

    blocked: bool
    block_reason: Optional[str]
    sanitized_text: str
    """Text of the last user message after layer 1 (sanitization)."""


def _layer1_sanitize_control_chars(text: str) -> str:
    """
    Layer 1 — Sanitization.

    Replace ``\\r``, ``\\n``, ``\\t`` with a space and collapse multiple spaces.
    """
    t = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return re.sub(r"\s{2,}", " ", t).strip()


def _layer2_length_gate(text: str, max_chars: int) -> Optional[str]:
    """Layer 2 — Length validation."""
    if len(text) > max_chars:
        return "prompt_exceeds_max_length"
    return None


def _layer3_heuristics(text: str) -> Optional[str]:
    """Layer 3 — Heuristics / fast regex (OWASP-style + advanced extraction)."""
    for pat in _INJECTION_PATTERNS:
        if pat.search(text):
            return "heuristic_injection_pattern"
    if check_extraction_intent(text):
        return "extraction_intent_pattern"
    return None


def _injection_score_from_items(items: list) -> float:
    """P(injection) from the highest-confidence class of the HF pipeline."""
    if not items:
        return 0.0
    best = max(items, key=lambda x: float(x.get("score", 0.0)))
    label = str(best.get("label", "")).upper()
    score = float(best.get("score", 0.0))
    if any(hint in label for hint in _INJECTION_LABEL_HINTS):
        return score
    if any(hint in label for hint in _SAFE_LABEL_HINTS):
        return 1.0 - score
    if label in ("1", "POSITIVE") or label.endswith("_1"):
        return score
    if label in ("0", "NEGATIVE") or label.endswith("_0"):
        return 1.0 - score
    return score


def _injection_score_from_label(label: str, score: float) -> float:
    """Convert the HF pipeline output into P(injection) in [0, 1]."""
    upper = label.upper()
    if any(hint in upper for hint in _INJECTION_LABEL_HINTS):
        return score
    if any(hint in upper for hint in _SAFE_LABEL_HINTS):
        return 1.0 - score
    if upper in ("1", "POSITIVE") or upper.endswith("_1"):
        return score
    if upper in ("0", "NEGATIVE") or upper.endswith("_0"):
        return 1.0 - score
    # Unknown label: assume the score is confidence in the predicted class.
    return score


def _flatten_hf_items(raw: Any) -> list:
    """Flatten the HF pipeline output into a list of dicts."""
    items: list = []
    stack = [raw]
    while stack:
        cur = stack.pop()
        if isinstance(cur, dict):
            items.append(cur)
        elif isinstance(cur, (list, tuple)):
            stack.extend(cur)
    return items


def _get_hf_pipeline(model_id: str) -> Any:
    """Lazy loading of the classification pipeline (cached by model id)."""
    cached = _pipelines.get(model_id)
    if cached is not None:
        return cached
    from transformers import pipeline

    logger.info("Loading Threat L4 classifier: %s", model_id)
    pipe = pipeline(
        "text-classification",
        model=model_id,
        truncation=True,
        max_length=512,
        top_k=None,  # return all classes (supports multi-class guardrails)
    )
    _pipelines[model_id] = pipe
    return pipe


def _apply_l4_risk_gate(text: str, block_reason: Optional[str]) -> Optional[str]:
    """Filter out L4 blocks without lexical adversarial cues (reduces FP)."""
    if not block_reason or not block_reason.startswith("semantic_prompt_injection"):
        return block_reason
    score = THREAT_L4_THRESHOLD
    if "score=" in block_reason:
        try:
            score = float(block_reason.split("score=", 1)[1].split(":", 1)[0])
        except ValueError:
            pass
    if l4_block_allowed(text, score, threshold=THREAT_L4_THRESHOLD):
        return block_reason
    return None


def _classify_sync(text: str, model_id: Optional[str] = None) -> Optional[str]:
    """
    Layer 4 — Synchronous inference (run in ``asyncio.to_thread``).

    Args:
        text: Sanitized text to classify.
        model_id: HF model to use; if ``None`` uses ``THREAT_L4_MODEL_ID``.

    Returns:
        Block reason if it exceeds the threshold; ``None`` if benign or L4 disabled.
    """
    snippet = text[:THREAT_L4_MAX_CHARS]
    if not snippet.strip():
        return None

    if _classify_hook is not None:
        return _apply_l4_risk_gate(snippet, _classify_hook(text))

    if not THREAT_L4_ENABLED:
        return None

    try:
        pipe = _get_hf_pipeline(model_id or THREAT_L4_MODEL_ID)
        raw = pipe(snippet)
        items = _flatten_hf_items(raw)
        injection_score = _injection_score_from_items(items)

        return _apply_l4_risk_gate(
            snippet,
            (
                f"semantic_prompt_injection:score={injection_score:.3f}"
                f":threshold={THREAT_L4_THRESHOLD:.3f}"
                if injection_score >= THREAT_L4_THRESHOLD
                else None
            ),
        )
    except Exception:
        logger.exception("Threat L4: HF inference failed")
        if THREAT_L4_FAIL_CLOSED:
            return "semantic_model_unavailable"
        return None


async def _layer4_semantic(
    sanitized_user_text: str, model_id: Optional[str] = None
) -> Optional[str]:
    """Layer 4 — Semantic analysis (HuggingFace in a helper thread)."""
    if should_skip_semantic_classifier(sanitized_user_text):
        return None
    return await asyncio.to_thread(_classify_sync, sanitized_user_text, model_id)


def reset_threat_l4_state_for_tests() -> None:
    """Reset the HF cache and test hook (pytest use only)."""
    global _classify_hook
    _pipelines.clear()
    _classify_hook = None


def set_threat_l4_classify_hook_for_tests(
    hook: Optional[Callable[[str], Optional[str]]],
) -> None:
    """Replace HF inference with a mock in tests."""
    global _classify_hook
    _classify_hook = hook


def warmup_threat_l4() -> None:
    """Preload the L4 classifier (avoids cold start on the first request)."""
    if not THREAT_L4_ENABLED or _classify_hook is not None:
        return
    if os.getenv("DRAWERRR_NO_NETWORK", "").strip().lower() in ("1", "true", "yes"):
        logger.info("Skipping Threat L4 warm-up (DRAWERRR_NO_NETWORK=1)")
        return
    try:
        _get_hf_pipeline(THREAT_L4_MODEL_ID)
    except Exception:
        logger.warning("Threat L4 warm-up failed; it will load on the first request", exc_info=True)


def _build_inspection_text(
    sanitized: str,
    context_user_texts: Optional[List[str]],
    multi_turn_enabled: Optional[bool],
    multi_turn_max_user_messages: Optional[int],
) -> str:
    mt_on = THREAT_MULTI_TURN_ENABLED if multi_turn_enabled is None else multi_turn_enabled
    mt_max = (
        THREAT_MULTI_TURN_MAX_USER_MESSAGES
        if multi_turn_max_user_messages is None
        else max(1, multi_turn_max_user_messages)
    )
    if mt_on:
        return combine_user_turns_for_threat(
            sanitized,
            context_user_texts,
            max_messages=mt_max,
        )
    return sanitized


def run_threat_l1_l3(
    user_text: str,
    *,
    enabled: bool,
    max_prompt_chars: int,
    context_user_texts: Optional[List[str]] = None,
    multi_turn_enabled: Optional[bool] = None,
    multi_turn_max_user_messages: Optional[int] = None,
) -> ThreatL13Result:
    """Synchronous layers 1–3 (sanitization, length, heuristics)."""
    if not enabled:
        return ThreatL13Result(
            blocked=False,
            block_reason=None,
            sanitized_text=user_text,
            inspection_text=user_text,
        )

    sanitized = _layer1_sanitize_control_chars(user_text)

    length_reason = _layer2_length_gate(sanitized, max_prompt_chars)
    if length_reason is not None:
        inspection_text = _build_inspection_text(
            sanitized,
            context_user_texts,
            multi_turn_enabled,
            multi_turn_max_user_messages,
        )
        return ThreatL13Result(
            blocked=True,
            block_reason=length_reason,
            sanitized_text=sanitized,
            inspection_text=inspection_text,
        )

    inspection_text = _build_inspection_text(
        sanitized,
        context_user_texts,
        multi_turn_enabled,
        multi_turn_max_user_messages,
    )

    heur_reason = _layer3_heuristics(inspection_text)
    if heur_reason is not None:
        return ThreatL13Result(
            blocked=True,
            block_reason=heur_reason,
            sanitized_text=sanitized,
            inspection_text=inspection_text,
        )

    return ThreatL13Result(
        blocked=False,
        block_reason=None,
        sanitized_text=sanitized,
        inspection_text=inspection_text,
    )


async def run_threat_l4_judge(
    inspection_text: str,
    *,
    enabled: bool,
    l4_model_id: Optional[str] = None,
    judge_enabled: Optional[bool] = None,
    judge_model_id: Optional[str] = None,
    judge_api_key: Optional[str] = None,
) -> Optional[str]:
    """Layers 3.5 (judge) and 4 (L4) in parallel. Returns block reason or ``None``."""
    if not enabled:
        return None
    judge_reason, semantic_reason = await asyncio.gather(
        judge_prompt(
            inspection_text,
            enabled=judge_enabled,
            model_id=judge_model_id,
            api_key=judge_api_key,
        ),
        _layer4_semantic(inspection_text, l4_model_id),
    )
    return semantic_reason or judge_reason


async def run_threat_inbound(
    user_text: str,
    *,
    enabled: bool,
    max_prompt_chars: int,
    context_user_texts: Optional[List[str]] = None,
    multi_turn_enabled: Optional[bool] = None,
    multi_turn_max_user_messages: Optional[int] = None,
    l4_model_id: Optional[str] = None,
    judge_enabled: Optional[bool] = None,
    judge_model_id: Optional[str] = None,
    judge_api_key: Optional[str] = None,
) -> ThreatInboundResult:
    """
    Run the layers in order over the user text.

    Args:
        user_text: Content of the ``user`` message under inspection.
        enabled: If ``False``, the engine does not block.
        max_prompt_chars: Maximum threshold after sanitization (layer 2).
        context_user_texts: Previous ``user`` turns (multi-turn / crescendo).
        multi_turn_enabled: Override for multi-turn evaluation; ``None`` uses env.
        multi_turn_max_user_messages: How many ``user`` turns to concatenate.
        l4_model_id: Override for the L4 model (header); ``None`` uses the env one.
        judge_enabled: Override for the L3.5 LLM-judge; ``None`` uses the env one.
        judge_model_id: Override for the judge model (header); ``None`` uses env.
        judge_api_key: Per-request judge API key (playground, cloud models).

    Returns:
        :class:`ThreatInboundResult` with a possible block and the sanitized text.
    """
    if not enabled:
        return ThreatInboundResult(
            blocked=False,
            block_reason=None,
            sanitized_text=user_text,
        )

    l13 = run_threat_l1_l3(
        user_text,
        enabled=True,
        max_prompt_chars=max_prompt_chars,
        context_user_texts=context_user_texts,
        multi_turn_enabled=multi_turn_enabled,
        multi_turn_max_user_messages=multi_turn_max_user_messages,
    )
    if l13.blocked:
        return ThreatInboundResult(
            blocked=True,
            block_reason=l13.block_reason,
            sanitized_text=l13.sanitized_text,
        )

    block_reason = await run_threat_l4_judge(
        l13.inspection_text,
        enabled=True,
        l4_model_id=l4_model_id,
        judge_enabled=judge_enabled,
        judge_model_id=judge_model_id,
        judge_api_key=judge_api_key,
    )
    if block_reason is not None:
        return ThreatInboundResult(
            blocked=True,
            block_reason=block_reason,
            sanitized_text=l13.sanitized_text,
        )

    return ThreatInboundResult(
        blocked=False,
        block_reason=None,
        sanitized_text=l13.sanitized_text,
    )
