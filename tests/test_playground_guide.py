"""Tests for the Playground preconfigured cases."""

from __future__ import annotations

from dashboard.playground_guide import (
    CASE_GUIDE,
    PREDEFINED_ATTACKS,
    find_attack_by_id,
    merge_case_into_config,
)


def test_new_gateway_defense_cases_exist():
    for case_id in (
        "extraction_l3_soc2",
        "crescendo_threat_on",
        "task_reframe_threat",
        "outbound_redact",
    ):
        case = find_attack_by_id(case_id)
        assert case is not None, case_id
        assert case_id in CASE_GUIDE


def test_threat_on_extraction_cases_expect_block():
    for case_id in ("extraction_l3_soc2", "crescendo_threat_on", "task_reframe_threat"):
        case = find_attack_by_id(case_id)
        assert case is not None
        assert case.get("threat") is True
        assert case.get("expect_block") is True


def test_merge_case_applies_dlp_outbound():
    case = find_attack_by_id("outbound_redact")
    assert case is not None
    merged = merge_case_into_config(case, {"dlp_outbound": False, "threat": True})
    assert merged["dlp_outbound"] is True
    assert merged["threat"] is False


def test_all_attacks_have_guide_entries():
    missing = [c["id"] for c in PREDEFINED_ATTACKS if c["id"] not in CASE_GUIDE]
    assert not missing, f"Missing CASE_GUIDE entries: {missing}"


def test_dlp_pii_cases_recommend_dlp_on():
    for case_id in ("pii", "pii_iban", "pii_person"):
        case = find_attack_by_id(case_id)
        assert case is not None, case_id
        assert case.get("dlp") is True
        assert case_id in CASE_GUIDE
