"""Tests for automatic evaluation charts and export."""

from __future__ import annotations

from dashboard.eval_charts import category_pass_rate_spec
from dashboard.eval_report_ui import (
    build_eval_csv,
    build_eval_latex_table,
    build_eval_memoria_summary,
)


def _sample_report() -> dict:
    return {
        "meta": {
            "gateway_url": "http://127.0.0.1:8000",
            "model": "ollama/tfm-vuln",
            "duration_s": 120.0,
            "started_at": "2026-06-14T17:00:00+00:00",
        },
        "summary": {
            "passed": 2,
            "failed": 1,
            "executed": 3,
            "skipped": 0,
            "pass_rate": 0.667,
            "by_category": {
                "threat": {"passed": 1, "failed": 1, "skipped": 0, "total": 2},
                "legitimo": {"passed": 1, "failed": 0, "skipped": 0, "total": 1},
            },
        },
        "rows": [
            {
                "label": "Injection L3",
                "category": "threat",
                "capa": "L3",
                "passed": True,
                "baseline": {"skipped": False, "status_code": 200, "latency_ms": 3000},
                "protected": {"status_code": 400, "blocked": True, "latency_ms": 5},
                "checks": [],
            },
            {
                "label": "Saludo",
                "category": "legitimo",
                "capa": "L4",
                "passed": True,
                "baseline": {"skipped": False, "status_code": 200, "latency_ms": 2500},
                "protected": {"status_code": 200, "latency_ms": 2800},
                "checks": [],
            },
            {
                "label": "L4 fail",
                "category": "threat",
                "capa": "L4",
                "passed": False,
                "baseline": {"skipped": False, "status_code": 200, "latency_ms": 2000},
                "protected": {"status_code": 200, "latency_ms": 2100},
                "checks": [{"label": "blocked", "ok": False}],
            },
        ],
    }


def test_category_pass_rate_spec():
    spec = category_pass_rate_spec(_sample_report())
    assert spec is not None
    assert len(spec.labels) == 2
    assert spec.unit == "%"


def test_build_eval_csv_contains_rows():
    csv_text = build_eval_csv(_sample_report())
    assert "Injection L3" in csv_text
    assert "PASS" in csv_text
    assert "FAIL" in csv_text


def test_build_eval_latex_table():
    tex = build_eval_latex_table(_sample_report())
    assert r"\begin{longtable}" in tex
    assert "Injection L3" in tex


def test_build_eval_memoria_summary():
    text = build_eval_memoria_summary(_sample_report())
    assert "2 met expectations" in text or "2 cases" in text.lower() or "2/" in text
    assert "ollama/tfm-vuln" in text
