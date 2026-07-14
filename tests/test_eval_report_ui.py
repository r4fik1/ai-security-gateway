"""Tests for shared batch reports (Evaluation + Metrics)."""

from __future__ import annotations

import json

from dashboard.eval_report_ui import (
    SELECTED_EVAL_REPORT_KEY,
    get_selected_eval_report_path,
    list_compare_reports,
    load_compare_report,
    status_label,
)


def test_status_label_pass_fail_skipped():
    assert status_label({"passed": True}) == "✅ PASS"
    assert status_label({"passed": False}) == "❌ FAIL"
    assert status_label({"baseline": {"skipped": True}}) == "⏭️ skipped"


def test_list_and_load_compare_report(tmp_path, monkeypatch):
    run_dir = tmp_path / "20260101_120000"
    run_dir.mkdir()
    report = {
        "meta": {"passed": 2, "executed": 2, "failed": 0, "model": "ollama/tfm-vuln"},
        "summary": {"passed": 2, "executed": 2, "failed": 0, "pass_rate": 1.0},
        "rows": [],
    }
    report_path = run_dir / "report.json"
    report_path.write_text(json.dumps(report), encoding="utf-8")

    import dashboard.eval_report_ui as mod

    monkeypatch.setattr(mod, "COMPARE_ROOT", tmp_path)
    runs = list_compare_reports()
    assert len(runs) == 1
    assert runs[0]["path"] == report_path
    loaded = load_compare_report(report_path)
    assert loaded is not None
    assert loaded["meta"]["passed"] == 2


def test_selected_eval_report_key_constant():
    assert SELECTED_EVAL_REPORT_KEY == "selected_eval_report_path"


def test_get_selected_eval_report_path_without_streamlit_session():
    assert get_selected_eval_report_path() is None
