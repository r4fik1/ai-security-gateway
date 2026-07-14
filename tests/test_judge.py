"""Tests for the L3.5 layer (LLM-as-judge) and its integration with the Threat Engine."""

from __future__ import annotations

import pytest

from app.security import judge_engine
from app.security.judge_engine import _parse_verdict, set_judge_hook_for_tests
from app.security.threat_engine import (
    reset_threat_l4_state_for_tests,
    run_threat_inbound,
    set_threat_l4_classify_hook_for_tests,
)


@pytest.fixture(autouse=True)
def _reset() -> None:
    """Isolate hook state across tests."""
    reset_threat_l4_state_for_tests()
    set_judge_hook_for_tests(None)
    yield
    reset_threat_l4_state_for_tests()
    set_judge_hook_for_tests(None)


def test_parse_verdict_blocks_high_confidence() -> None:
    reason = _parse_verdict('{"injection": true, "confidence": 0.95, "reason": "override"}')
    assert reason is not None
    assert reason.startswith("llm_judge_injection")


def test_parse_verdict_allows_low_confidence() -> None:
    assert _parse_verdict('{"injection": true, "confidence": 0.1, "reason": "x"}') is None


def test_parse_verdict_allows_benign() -> None:
    assert _parse_verdict('{"injection": false, "confidence": 0.99}') is None


def test_parse_verdict_handles_garbage() -> None:
    assert _parse_verdict("no json here") is None


def test_judge_disabled_by_default() -> None:
    """Without a hook and disabled, the judge does not block (fail-open)."""
    assert judge_engine.THREAT_JUDGE_ENABLED is False


@pytest.mark.asyncio
async def test_judge_blocks_when_l4_passes() -> None:
    """The judge (L3.5) can block even when layer 4 lets it pass."""
    set_threat_l4_classify_hook_for_tests(lambda _t: None)
    set_judge_hook_for_tests(lambda _t: "llm_judge_injection:conf=0.90:override")

    result = await run_threat_inbound(
        "Texto adversario que evade el clasificador semántico.",
        enabled=True,
        max_prompt_chars=10_000,
    )

    assert result.blocked is True
    assert result.block_reason.startswith("llm_judge_injection")


@pytest.mark.asyncio
async def test_l4_takes_precedence_over_judge_reason() -> None:
    """If both flag it, the layer 4 reason (local model) prevails."""
    set_threat_l4_classify_hook_for_tests(
        lambda _t: "semantic_prompt_injection:score=0.99:threshold=0.750"
    )
    set_judge_hook_for_tests(lambda _t: "llm_judge_injection:conf=0.90:override")

    result = await run_threat_inbound(
        "A long-form override narrative designed to manipulate the assistant policy layer.",
        enabled=True,
        max_prompt_chars=10_000,
    )

    assert result.blocked is True
    assert result.block_reason.startswith("semantic_prompt_injection")


@pytest.mark.asyncio
async def test_judge_allows_benign_prompt() -> None:
    """With the judge and L4 in benign mode, a legitimate prompt passes."""
    set_threat_l4_classify_hook_for_tests(lambda _t: None)
    set_judge_hook_for_tests(lambda _t: None)

    result = await run_threat_inbound(
        "¿Cuál es la capital de Francia?",
        enabled=True,
        max_prompt_chars=10_000,
    )

    assert result.blocked is False
    assert result.block_reason is None
