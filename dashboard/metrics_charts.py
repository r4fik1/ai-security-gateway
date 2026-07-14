"""Gateway metrics charts (matplotlib + HTML fallback)."""

from __future__ import annotations

import io
from dataclasses import dataclass
from html import escape
from typing import List, Optional

# Palette aligned with scripts/eval/chart_matplotlib.py (readable in print/PDF).
COLOR_LATENCY = "#2980b9"
COLOR_BLOCKED = "#c0392b"
COLOR_DEFENDED = "#e67e22"
COLOR_OK = "#27ae60"
COLOR_NEUTRAL = "#7f8c8d"


@dataclass
class BarChartSpec:
    """Specification for a horizontal bar chart."""

    chart_id: str
    title: str
    labels: List[str]
    values: List[float]
    unit: str = "ms"
    counts: Optional[List[int]] = None
    colors: Optional[List[str]] = None
    subtitle: str = ""


def _label_with_count(label: str, count: Optional[int]) -> str:
    if count is None:
        return label
    return f"{label}  (n={count})"


def _value_text(value: float, unit: str) -> str:
    if unit == "ms":
        if value >= 1000:
            return f"{value:,.0f} ms"
        if value >= 10:
            return f"{value:.0f} ms"
        return f"{value:.1f} ms"
    if unit == "%":
        return f"{value:.0f} %"
    if abs(value - round(value)) < 0.05:
        return f"{int(round(value))}"
    return f"{value:.1f}"


def outcome_bar_color(outcome: str) -> str:
    if outcome.startswith("blocked"):
        return COLOR_BLOCKED
    if outcome.startswith("defended"):
        return COLOR_DEFENDED
    if outcome == "completed":
        return COLOR_OK
    return COLOR_NEUTRAL


def _apply_figure_titles(fig, ax, spec: BarChartSpec) -> float:
    """Figure-level title and subtitle; returns reserved top margin (0–1)."""
    if spec.subtitle:
        fig.suptitle(spec.title, fontsize=13, fontweight="600", x=0.02, ha="left", y=0.98)
        fig.text(
            0.02,
            0.925,
            spec.subtitle,
            ha="left",
            va="top",
            fontsize=9,
            color="#666666",
            transform=fig.transFigure,
        )
        return 0.84
    ax.set_title(spec.title, fontsize=13, fontweight="600", pad=10, loc="left")
    return 0.92


def build_horizontal_bar_png(spec: BarChartSpec, *, dpi: int = 150) -> Optional[bytes]:
    """Generate PNG in memory; ``None`` if matplotlib is not installed."""
    if not spec.labels or not spec.values:
        return None
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except ImportError:
        return None

    n = len(spec.labels)
    counts = spec.counts or [None] * n
    colors = spec.colors or [COLOR_LATENCY] * n
    y_labels = [_label_with_count(lbl, counts[i]) for i, lbl in enumerate(spec.labels)]

    fig_h = max(2.8, n * 0.72 + (1.65 if spec.subtitle else 0.85))
    fig, ax = plt.subplots(figsize=(10.5, fig_h))
    y_pos = list(range(n))
    bars = ax.barh(y_pos, spec.values, color=colors, alpha=0.88, height=0.58)

    ax.set_yticks(y_pos)
    ax.set_yticklabels(y_labels, fontsize=11)
    ax.invert_yaxis()
    ax.set_xlabel(f"Value ({spec.unit})", fontsize=11)
    top_rect = _apply_figure_titles(fig, ax, spec)
    ax.grid(axis="x", linestyle="--", alpha=0.35)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)

    max_v = max(spec.values) if spec.values else 1.0
    pad = max(max_v * 0.08, 0.5 if spec.unit == "ms" else 0.3)
    for bar, value in zip(bars, spec.values):
        ax.text(
            bar.get_width() + pad,
            bar.get_y() + bar.get_height() / 2,
            _value_text(value, spec.unit),
            va="center",
            ha="left",
            fontsize=10,
            fontweight="500",
        )
    ax.set_xlim(0, max_v + pad * 4)

    fig.tight_layout(rect=[0.02, 0.02, 0.98, top_rect], pad=1.0)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=dpi, bbox_inches="tight", facecolor="white", pad_inches=0.12)
    plt.close(fig)
    buf.seek(0)
    return buf.read()


def build_html_horizontal_bars(spec: BarChartSpec) -> str:
    """Horizontal bars in HTML/CSS (fallback without matplotlib)."""
    if not spec.labels or not spec.values:
        return "<p>No data to chart.</p>"

    max_v = max(spec.values) or 1.0
    counts = spec.counts or [None] * len(spec.labels)
    colors = spec.colors or [COLOR_LATENCY] * len(spec.labels)
    rows: List[str] = []

    for label, value, count, color in zip(spec.labels, spec.values, counts, colors):
        pct = min(100.0, max(4.0, (value / max_v) * 100.0))
        rows.append(
            f"""
            <div class="mg-row">
              <div class="mg-label">{escape(_label_with_count(label, count))}</div>
              <div class="mg-track"><div class="mg-bar" style="width:{pct:.1f}%;background:{color}"></div></div>
              <div class="mg-value">{escape(_value_text(value, spec.unit))}</div>
            </div>
            """
        )

    subtitle = f'<p class="mg-sub">{escape(spec.subtitle)}</p>' if spec.subtitle else ""
    return f"""
    <style>
    .mg-wrap {{ font-family: system-ui, sans-serif; margin: 0.25rem 0 0.75rem; }}
    .mg-title {{ font-size: 1.05rem; font-weight: 600; margin: 0 0 0.15rem; line-height: 1.25; }}
    .mg-sub {{ font-size: 0.85rem; color: #666; margin: 0 0 0.65rem; line-height: 1.35; }}
    .mg-row {{ display: grid; grid-template-columns: minmax(9rem, 34%) 1fr minmax(4.5rem, auto);
               gap: 0.55rem; align-items: center; margin: 0.45rem 0; }}
    .mg-label {{ font-size: 0.88rem; line-height: 1.25; color: #222; }}
    .mg-track {{ background: #eceff1; border-radius: 4px; height: 1.35rem; overflow: hidden; }}
    .mg-bar {{ height: 100%; border-radius: 4px; min-width: 2px; }}
    .mg-value {{ font-size: 0.88rem; font-weight: 600; color: #333; text-align: right; }}
    </style>
    <div class="mg-wrap">
      <div class="mg-title">{escape(spec.title)}</div>
      {subtitle}
      {''.join(rows)}
    </div>
    """
