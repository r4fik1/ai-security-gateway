#!/usr/bin/env python3
"""Worker subprocess: generates PNG with matplotlib (isolated from the main process)."""

from __future__ import annotations

import json
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional


def _short_block_reason(reason: Optional[str]) -> str:
    if not reason:
        return "—"
    if reason.startswith("semantic_prompt_injection"):
        return "L4_semantic"
    if reason == "heuristic_injection_pattern":
        return "L3_heuristic"
    if reason == "prompt_exceeds_max_length":
        return "L2_length"
    if len(reason) > 40:
        return reason[:37] + "..."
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


def main() -> int:
    if len(sys.argv) != 3:
        print("Usage: chart_matplotlib.py results.json charts_dir", file=sys.stderr)
        return 2

    results_path = Path(sys.argv[1])
    charts_dir = Path(sys.argv[2])
    charts_dir.mkdir(parents=True, exist_ok=True)

    with results_path.open(encoding="utf-8") as fh:
        data = json.load(fh)

    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    case_summary: List[Dict[str, Any]] = data.get("case_summary", [])
    runs: List[Dict[str, Any]] = data.get("runs", [])

    if case_summary:
        short_labels = [c["case_id"] for c in case_summary]
        means = [c["latency_ms_mean"] for c in case_summary]
        stds = [c["latency_ms_std"] for c in case_summary]
        colors = []
        for c in case_summary:
            if c["category"].startswith("injection"):
                colors.append("#e74c3c")
            elif c["category"] == "pii":
                colors.append("#3498db")
            elif c["category"] == "legitimo":
                colors.append("#2ecc71")
            else:
                colors.append("#95a5a6")

        fig_h = max(6, len(short_labels) * 0.55)
        fig, ax = plt.subplots(figsize=(14, fig_h))
        y_pos = range(len(short_labels))
        ax.barh(list(y_pos), means, xerr=stds, color=colors, alpha=0.85, capsize=3, height=0.65)
        ax.set_yticks(list(y_pos))
        ax.set_yticklabels(short_labels, fontsize=10)
        ax.set_xlabel("Average latency (ms)", fontsize=11)
        ax.set_title("Latency by evaluation case", fontsize=12, pad=12)
        ax.grid(axis="x", alpha=0.3)
        for i, (mean, cat) in enumerate(zip(means, case_summary)):
            ax.text(
                mean + (stds[i] if i < len(stds) else 0) + 0.5,
                i,
                _category_label(cat["category"]),
                va="center",
                fontsize=8,
                color="#555555",
            )
        fig.tight_layout(pad=1.2)
        fig.savefig(
            charts_dir / "latencia_por_caso.png",
            dpi=150,
            bbox_inches="tight",
            pad_inches=0.15,
        )
        plt.close(fig)

    reasons = Counter(_short_block_reason(r.get("block_reason")) for r in runs if r.get("blocked"))
    if reasons:
        fig, ax = plt.subplots(figsize=(10, 6))
        items = reasons.most_common()
        x_labels = [k for k, _ in items]
        ax.bar(x_labels, [v for _, v in items], color="#c0392b", alpha=0.85)
        ax.set_ylabel("No. of blocks", fontsize=11)
        ax.set_xlabel("Reason (Threat layer)", fontsize=11)
        ax.set_title("Blocks by reason", fontsize=12, pad=12)
        ax.tick_params(axis="x", labelsize=10)
        ax.tick_params(axis="y", labelsize=10)
        plt.setp(ax.get_xticklabels(), rotation=45, ha="right")
        fig.tight_layout(pad=1.2)
        fig.savefig(
            charts_dir / "bloqueos_por_motivo.png",
            dpi=150,
            bbox_inches="tight",
            pad_inches=0.15,
        )
        plt.close(fig)

    by_cat: Dict[str, List[bool]] = defaultdict(list)
    for r in runs:
        by_cat[r.get("category", "unknown")].append(bool(r.get("passed")))

    if by_cat:
        cats = sorted(by_cat.keys())
        rates = [sum(by_cat[c]) / len(by_cat[c]) * 100 for c in cats]
        cat_labels = [_category_label(c) for c in cats]
        fig, ax = plt.subplots(figsize=(11, 6))
        bar_colors = ["#2ecc71" if r >= 80 else "#f39c12" if r >= 50 else "#e74c3c" for r in rates]
        ax.bar(cat_labels, rates, color=bar_colors, alpha=0.9, width=0.6)
        ax.set_ylim(0, 110)
        ax.set_ylabel("Success rate (%)", fontsize=11)
        ax.set_title("Success rate by category", fontsize=12, pad=12)
        ax.axhline(100, color="#bdc3c7", linestyle="--", linewidth=0.8)
        ax.tick_params(axis="x", labelsize=10)
        ax.tick_params(axis="y", labelsize=10)
        plt.setp(ax.get_xticklabels(), rotation=45, ha="right")
        for i, rate in enumerate(rates):
            ax.text(i, min(rate + 3, 106), f"{rate:.0f}%", ha="center", fontsize=10)
        fig.tight_layout(pad=1.2)
        fig.savefig(
            charts_dir / "tasa_exito.png",
            dpi=150,
            bbox_inches="tight",
            pad_inches=0.15,
        )
        plt.close(fig)

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
