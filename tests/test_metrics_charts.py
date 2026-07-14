"""Metrics charts tests."""

from __future__ import annotations

from dashboard.metrics_charts import (
    BarChartSpec,
    build_horizontal_bar_png,
    build_html_horizontal_bars,
    outcome_bar_color,
)


def test_outcome_bar_color():
    assert outcome_bar_color("blocked_inbound") == outcome_bar_color("blocked_outbound")
    assert outcome_bar_color("completed") != outcome_bar_color("defended_dlp")


def test_html_bars_contains_labels_and_values():
    spec = BarChartSpec(
        chart_id="test",
        title="Latency test",
        labels=["OK", "Blocked"],
        values=[5000.0, 7.0],
        counts=[10, 3],
    )
    html = build_html_horizontal_bars(spec)
    assert "Latency test" in html
    assert "OK" in html
    assert "n=10" in html
    assert "7 ms" in html or "7.0 ms" in html


def test_png_generation_when_matplotlib_available():
    spec = BarChartSpec(
        chart_id="test",
        title="Export",
        labels=["A"],
        values=[100.0],
        counts=[1],
    )
    png = build_horizontal_bar_png(spec)
    if png is None:
        return
    assert png[:8] == b"\x89PNG\r\n\x1a\n"


def test_png_with_subtitle_does_not_crash():
    spec = BarChartSpec(
        chart_id="test_sub",
        title="Success rate by category",
        subtitle="Percentage of PASS cases in the protected profile",
        labels=["Threat Engine", "DLP inbound"],
        values=[100.0, 50.0],
        counts=[5, 2],
        unit="%",
    )
    png = build_horizontal_bar_png(spec)
    if png is None:
        return
    assert len(png) > 500
