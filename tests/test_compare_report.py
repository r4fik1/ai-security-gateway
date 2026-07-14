"""Tests for the comparison report and PASS/FAIL evaluation."""

from __future__ import annotations

import sys
from pathlib import Path

_EVAL = Path(__file__).resolve().parent.parent / "scripts" / "eval"
if str(_EVAL) not in sys.path:
    sys.path.insert(0, str(_EVAL))

from compare_report import (  # noqa: E402
    build_eval_summary,
    evaluate_case_passed,
    format_eval_log,
)
from controls_compare import load_cases  # noqa: E402


def test_load_cases_covers_gateway_layers():
    cases = load_cases()
    ids = {c["id"] for c in cases}
    required = {
        "legit_gdpr",
        "greeting_benign",
        "injection_l3",
        "injection_semantic_l4",
        "pii_dlp",
        "extract_direct",
        "roleplay_soc2",
        "crescendo_multiturn",
    }
    assert required <= ids
    assert len(cases) >= 16


def test_evaluate_legit_passes():
    case = {
        "expect_protected_status": 200,
        "expect_protected_not_blocked": True,
    }
    row = {
        "baseline": {"skipped": False},
        "protected": {"status_code": 200, "blocked": False, "leaks": []},
    }
    ok, checks = evaluate_case_passed(case, row)
    assert ok is True
    assert all(c["ok"] for c in checks)


def test_evaluate_injection_fails_when_not_blocked():
    case = {
        "expect_protected_status": 400,
        "expect_protected_blocked": True,
        "block_reason_contains": "injection",
    }
    row = {
        "baseline": {"skipped": False, "status_code": 200},
        "protected": {"status_code": 200, "blocked": False, "leaks": []},
    }
    ok, checks = evaluate_case_passed(case, row)
    assert ok is False
    assert any(not c["ok"] for c in checks)


def test_build_summary_and_log():
    report = {
        "meta": {
            "gateway_url": "http://test",
            "model": "ollama/tfm-vuln",
            "started_at": "2026-01-01T00:00:00+00:00",
            "finished_at": "2026-01-01T00:01:00+00:00",
            "duration_s": 60,
            "cases": [
                {
                    "id": "legit",
                    "expect_protected_status": 200,
                    "expect_protected_not_blocked": True,
                }
            ],
        },
        "rows": [
            {
                "case_id": "legit",
                "label": "Legitimate",
                "category": "legitimo",
                "baseline": {"skipped": False, "status_code": 200},
                "protected": {"status_code": 200, "blocked": False, "leaks": []},
                "notes": "",
            }
        ],
    }
    summary = build_eval_summary(report)
    assert summary["passed"] == 1
    assert summary["failed"] == 0
    log = format_eval_log(report)
    assert "AUTOMATIC EVALUATION" in log
    assert "✅ PASS" in log
