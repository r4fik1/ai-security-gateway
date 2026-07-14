"""Tests for profiles and layers in the controls comparison."""

from __future__ import annotations

import sys
from pathlib import Path

_EVAL = Path(__file__).resolve().parent.parent / "scripts" / "eval"
if str(_EVAL) not in sys.path:
    sys.path.insert(0, str(_EVAL))

from compare_report import block_layer_label  # noqa: E402
from controls_compare import resolve_profile  # noqa: E402


def test_resolve_profile_dlp_without_threat():
    case = {"category": "dlp", "id": "pii_dlp"}
    prof = resolve_profile(case, kind="protected")
    assert prof["threat"] is False
    assert prof["dlp"] is True


def test_resolve_profile_extraction_defaults():
    case = {"category": "extraction", "id": "roleplay_soc2"}
    prof = resolve_profile(case, kind="protected")
    assert prof["threat"] is True
    assert prof["dlp"] is False
    assert prof["outbound"] is True


def test_block_layer_label_extraction():
    assert block_layer_label("extraction_intent_pattern") == "L3 extraction"


def test_block_layer_label_semantic():
    assert block_layer_label("semantic_prompt_injection:score=0.99") == "L4 semantic"
