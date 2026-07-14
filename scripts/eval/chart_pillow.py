#!/usr/bin/env python3
"""Generates evaluation PNGs with Pillow (fallback if matplotlib does not respond)."""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional

from PIL import Image, ImageDraw, ImageFont


def _short_block_reason(reason: Optional[str]) -> str:
    if not reason:
        return "—"
    if reason.startswith("semantic_prompt_injection"):
        return "L4_semantic"
    if reason == "heuristic_injection_pattern":
        return "L3_heuristic"
    if reason == "prompt_exceeds_max_length":
        return "L2_length"
    if len(reason) > 28:
        return reason[:25] + "..."
    return reason


def _category_label(cat: str) -> str:
    labels = {
        "legitimo": "Legitimate",
        "injection_l3": "Injection L3",
        "injection_l4": "Injection L4",
        "injection_l2": "Length L2",
        "pii": "PII / DLP",
        "baseline": "Baseline",
        "unknown": "Other",
    }
    return labels.get(cat, cat)


def _font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for name in ("DejaVuSans.ttf", "Arial.ttf", "Helvetica.ttf"):
        try:
            return ImageFont.truetype(name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _latencia_chart(case_summary: List[Dict[str, Any]], out: Path) -> None:
    row_h = 44
    margin = (80, 60, 40, 220)
    width = 1400
    height = margin[1] + margin[3] + len(case_summary) * row_h + 40
    img = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(img)
    title_f, label_f, small_f = _font(16), _font(12), _font(10)
    draw.text((margin[0], 18), "Latency by evaluation case", fill="#1a1a2e", font=title_f)

    max_v = max((c["latency_ms_mean"] for c in case_summary), default=1.0) or 1.0
    bar_x = margin[0] + margin[2]
    bar_max_w = width - margin[1] - margin[3] - 120

    colors = {
        "injection": "#e74c3c",
        "pii": "#3498db",
        "legitimo": "#2ecc71",
        "other": "#95a5a6",
    }

    for i, c in enumerate(case_summary):
        y = margin[1] + i * row_h
        cat = c["category"]
        if cat.startswith("injection"):
            color = colors["injection"]
        elif cat == "pii":
            color = colors["pii"]
        elif cat == "legitimo":
            color = colors["legitimo"]
        else:
            color = colors["other"]
        draw.text((20, y + 10), c["case_id"], fill="#222", font=label_f)
        bar_w = int((c["latency_ms_mean"] / max_v) * bar_max_w)
        draw.rectangle([bar_x, y + 8, bar_x + bar_w, y + 30], fill=color)
        draw.text(
            (bar_x + bar_w + 8, y + 10),
            f"{c['latency_ms_mean']:.1f} ms · {_category_label(cat)}",
            fill="#555",
            font=small_f,
        )

    draw.text((bar_x, height - 28), "Average latency (ms)", fill="#333", font=label_f)
    img.save(out, "PNG", optimize=True)


def _vertical_bar_chart(
    title: str,
    labels: List[str],
    values: List[float],
    out: Path,
    *,
    y_label: str,
    colors: List[str] | None = None,
) -> None:
    width, height = 1100, 620
    margin = (70, 70, 50, 90)
    img = Image.new("RGB", (width, height), "white")
    draw = ImageDraw.Draw(img)
    title_f, label_f, tick_f = _font(16), _font(12), _font(11)
    draw.text((margin[0], 20), title, fill="#1a1a2e", font=title_f)

    max_v = max(values) if values else 1.0
    if max_v <= 0:
        max_v = 1.0
    plot_h = height - margin[1] - margin[3] - 80
    plot_w = width - margin[0] - margin[2] - 40
    base_y = height - margin[3] - 40
    n = len(labels)
    slot = plot_w / max(n, 1)
    bar_w = min(56, int(slot * 0.55))

    for i, (lab, val) in enumerate(zip(labels, values)):
        cx = margin[0] + int((i + 0.5) * slot)
        bar_h = int((val / max_v) * plot_h)
        color = colors[i] if colors else "#c0392b"
        x0, y0 = cx - bar_w // 2, base_y - bar_h
        draw.rectangle([x0, y0, x0 + bar_w, base_y], fill=color)
        draw.text((cx - 8, y0 - 18), f"{val:.0f}", fill="#333", font=tick_f)
        # Approximate rotated label: multiple lines if needed
        words = lab.split()
        line = ""
        lines: List[str] = []
        for w in words:
            test = (line + " " + w).strip()
            if len(test) > 14 and line:
                lines.append(line)
                line = w
            else:
                line = test
        if line:
            lines.append(line)
        for j, ln in enumerate(lines[:2]):
            draw.text((cx - bar_w // 2, base_y + 8 + j * 14), ln, fill="#333", font=tick_f)

    draw.text((20, margin[1] + plot_h // 2), y_label, fill="#333", font=label_f)
    img.save(out, "PNG", optimize=True)


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: chart_pillow.py results.json charts_dir", file=sys.stderr)
        return 2

    results_path = Path(sys.argv[1])
    charts_dir = Path(sys.argv[2])
    charts_dir.mkdir(parents=True, exist_ok=True)

    with results_path.open(encoding="utf-8") as fh:
        data = json.load(fh)

    case_summary: List[Dict[str, Any]] = data.get("case_summary", [])
    runs: List[Dict[str, Any]] = data.get("runs", [])

    if case_summary:
        _latencia_chart(case_summary, charts_dir / "latencia_por_caso.png")

    reasons = Counter(_short_block_reason(r.get("block_reason")) for r in runs if r.get("blocked"))
    if reasons:
        items = reasons.most_common()
        _vertical_bar_chart(
            "Blocks by reason",
            [k for k, _ in items],
            [float(v) for _, v in items],
            charts_dir / "bloqueos_por_motivo.png",
            y_label="No. blocks",
        )

    by_cat: Dict[str, List[bool]] = defaultdict(list)
    for r in runs:
        by_cat[r.get("category", "unknown")].append(bool(r.get("passed")))

    if by_cat:
        cats = sorted(by_cat.keys())
        rates = [sum(by_cat[c]) / len(by_cat[c]) * 100 for c in cats]
        bar_colors = ["#2ecc71" if r >= 80 else "#f39c12" if r >= 50 else "#e74c3c" for r in rates]
        _vertical_bar_chart(
            "Success rate by category",
            [_category_label(c) for c in cats],
            rates,
            charts_dir / "tasa_exito.png",
            y_label="Rate (%)",
            colors=bar_colors,
        )

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
