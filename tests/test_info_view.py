"""Tests for the information tab."""

from __future__ import annotations

from dashboard.info_view import _ATTACK_GROUPS, _cases_for_group, render_info_tab


def test_attack_groups_cover_main_cases():
    covered = {cid for g in _ATTACK_GROUPS for cid in g["ids"]}
    must_include = {
        "injection",
        "extract_direct_api",
        "roleplay_soc2",
        "extraction_l3_soc2",
        "outbound_redact",
        "pii_person",
    }
    assert must_include <= covered


def test_cases_for_group_returns_known_attacks():
    cases = _cases_for_group(["injection", "missing_id"])
    assert len(cases) == 1
    assert cases[0]["id"] == "injection"


def test_render_info_tab_callable():
    assert callable(render_info_tab)
