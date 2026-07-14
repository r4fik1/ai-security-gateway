"""Charts for the automatic evaluation (controls_compare) for dashboard and thesis."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from dashboard.metrics_charts import (
    COLOR_DEFENDED,
    COLOR_LATENCY,
    COLOR_OK,
    BarChartSpec,
)

CATEGORY_LABELS: Dict[str, str] = {
    "legitimo": "Legitimate / anti FP",
    "threat": "Threat Engine",
    "dlp": "DLP inbound",
    "extraction": "Advanced extraction",
    "outbound": "DLP outbound",
}

COLOR_FAIL = "#e74c3c"
COLOR_SKIP = "#bdc3c7"


def _executed_rows(report: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = report.get("rows") or []
    return [r for r in rows if not (r.get("baseline") or {}).get("skipped")]


def category_pass_rate_spec(report: Dict[str, Any]) -> Optional[BarChartSpec]:
    summary = report.get("summary") or {}
    by_cat: Dict[str, Dict[str, int]] = summary.get("by_category") or {}
    if not by_cat:
        return None

    labels: List[str] = []
    values: List[float] = []
    counts: List[int] = []
    colors: List[str] = []

    for cat in sorted(by_cat.keys()):
        stats = by_cat[cat]
        total = int(stats.get("total") or 0)
        skipped = int(stats.get("skipped") or 0)
        passed = int(stats.get("passed") or 0)
        executed = total - skipped
        if executed <= 0:
            continue
        rate = round(passed / executed * 100.0, 1)
        labels.append(CATEGORY_LABELS.get(cat, cat))
        values.append(rate)
        counts.append(executed)
        if rate >= 100:
            colors.append(COLOR_OK)
        elif rate >= 50:
            colors.append(COLOR_DEFENDED)
        else:
            colors.append(COLOR_FAIL)

    if not labels:
        return None

    return BarChartSpec(
        chart_id="eval_pass_rate_by_category",
        title="Success rate by category",
        subtitle="Percentage of PASS cases (expectations met) in protected profile",
        labels=labels,
        values=values,
        counts=counts,
        colors=colors,
        unit="%",
    )


def category_case_counts_spec(report: Dict[str, Any]) -> Optional[BarChartSpec]:
    summary = report.get("summary") or {}
    by_cat = summary.get("by_category") or {}
    if not by_cat:
        return None

    labels: List[str] = []
    values: List[float] = []
    counts: List[int] = []
    colors: List[str] = []

    for cat in sorted(by_cat.keys()):
        stats = by_cat[cat]
        passed = int(stats.get("passed") or 0)
        failed = int(stats.get("failed") or 0)
        int(stats.get("skipped") or 0)
        total = int(stats.get("total") or 0)
        labels.append(CATEGORY_LABELS.get(cat, cat))
        values.append(float(passed))
        counts.append(total)
        colors.append(
            COLOR_OK if failed == 0 and passed > 0 else COLOR_FAIL if failed else COLOR_SKIP
        )

    return BarChartSpec(
        chart_id="eval_pass_count_by_category",
        title="PASS cases by category",
        subtitle="Absolute number of cases that passed all checks",
        labels=labels,
        values=values,
        counts=counts,
        colors=colors,
        unit="n",
    )


def case_latency_protected_spec(report: Dict[str, Any]) -> Optional[BarChartSpec]:
    rows = _executed_rows(report)
    executed = [r for r in rows if r.get("status") != "skipped"]
    if not executed:
        return None

    labels: List[str] = []
    values: List[float] = []
    colors: List[str] = []

    for row in executed:
        label = str(row.get("label") or row.get("case_id") or "—")
        if len(label) > 42:
            label = label[:39] + "…"
        protected = row.get("protected") or {}
        lat = float(protected.get("latency_ms") or 0)
        labels.append(label)
        values.append(lat)
        colors.append(COLOR_OK if row.get("passed") else COLOR_FAIL)

    return BarChartSpec(
        chart_id="eval_latency_protected",
        title="Latency with controls by case",
        subtitle="Response time in protected profile (green=PASS, red=FAIL)",
        labels=labels,
        values=values,
        colors=colors,
        unit="ms",
    )


def baseline_vs_protected_latency_spec(report: Dict[str, Any]) -> Optional[BarChartSpec]:
    """Average baseline vs protected latency aggregated by category."""
    rows = _executed_rows(report)
    executed = [r for r in rows if r.get("status") != "skipped"]
    if not executed:
        return None

    accum: Dict[str, Dict[str, float]] = {}
    for row in executed:
        cat = str(row.get("category") or "other")
        slot = accum.setdefault(cat, {"b_sum": 0.0, "p_sum": 0.0, "n": 0.0})
        slot["b_sum"] += float((row.get("baseline") or {}).get("latency_ms") or 0)
        slot["p_sum"] += float((row.get("protected") or {}).get("latency_ms") or 0)
        slot["n"] += 1.0

    # Two series in one chart: we use a spec with duplicated baseline/protected labels
    labels: List[str] = []
    values: List[float] = []
    colors: List[str] = []

    for cat in sorted(accum.keys()):
        stats = accum[cat]
        n = stats["n"] or 1.0
        cat_label = CATEGORY_LABELS.get(cat, cat)
        labels.append(f"{cat_label} · without controls")
        values.append(round(stats["b_sum"] / n, 1))
        colors.append(COLOR_SKIP)
        labels.append(f"{cat_label} · with controls")
        values.append(round(stats["p_sum"] / n, 1))
        colors.append(COLOR_LATENCY)

    return BarChartSpec(
        chart_id="eval_latency_baseline_vs_protected",
        title="Average latency by category (without vs with controls)",
        subtitle="Aggregated comparison; inbound blocks usually reduce latency in protected",
        labels=labels,
        values=values,
        colors=colors,
        unit="ms",
    )
