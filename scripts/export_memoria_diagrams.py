#!/usr/bin/bin python3
"""Generates PNG flow diagrams for the master's thesis LaTeX document."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch

_FIGURAS = Path(
    "/Users/marcosmartin/Desktop/TFM/Plantilla latex/Plantilla LATEX TFE TFM UNIR/figuras"
)

_BOX = dict(boxstyle="round,pad=0.32", linewidth=1.1, edgecolor="#333333")
_DECISION = dict(boxstyle="round,pad=0.28", linewidth=1.1, edgecolor="#333333")


def _rect(ax, cx, cy, text, *, w, h, fc, fontsize=8.5, weight="normal"):
    patch = FancyBboxPatch((cx - w / 2, cy - h / 2), w, h, facecolor=fc, **_BOX)
    ax.add_patch(patch)
    ax.text(
        cx,
        cy,
        text,
        ha="center",
        va="center",
        fontsize=fontsize,
        fontweight=weight,
        linespacing=1.25,
    )
    return cy - h / 2


def _diamond(ax, cx, cy, text, *, w, h, fc="#FFF3CD", fontsize=8):
    patch = FancyBboxPatch((cx - w / 2, cy - h / 2), w, h, facecolor=fc, **_DECISION)
    ax.add_patch(patch)
    ax.text(cx, cy, text, ha="center", va="center", fontsize=fontsize, linespacing=1.2)
    return cy - h / 2


def _arrow_v(ax, y_from, y_to, x, label=None):
    ax.add_patch(
        FancyArrowPatch(
            (x, y_from),
            (x, y_to),
            arrowstyle="-|>",
            mutation_scale=11,
            linewidth=1.0,
            color="#333333",
            shrinkA=3,
            shrinkB=3,
        )
    )
    if label:
        ax.text(x + 0.12, (y_from + y_to) / 2, label, fontsize=7, color="#555555", va="center")


def _arrow_h(ax, x_from, x_to, y, label=None):
    ax.add_patch(
        FancyArrowPatch(
            (x_from, y),
            (x_to, y),
            arrowstyle="-|>",
            mutation_scale=11,
            linewidth=1.0,
            color="#C0392B",
            shrinkA=3,
            shrinkB=3,
        )
    )
    if label:
        ax.text((x_from + x_to) / 2, y + 0.12, label, fontsize=7, color="#C0392B", ha="center")


def export_gateway_flow(out: Path) -> None:
    """Vertical flow: main column on the left, HTTP 400 rejections on the right."""
    fig_w, fig_h = 9.2, 12.8
    fig, ax = plt.subplots(figsize=(fig_w, fig_h))
    ax.set_xlim(0, fig_w)
    ax.set_ylim(0, fig_h)
    ax.axis("off")

    cx = 3.4  # main column
    rx = 7.55  # rejections column
    w_main = 4.35
    w_reject = 2.55
    h_step = 0.72
    h_dec = 0.62
    gap = 0.38

    y = fig_h - 0.55

    def step(text, fc):
        nonlocal y
        bottom = _rect(ax, cx, y, text, w=w_main, h=h_step, fc=fc)
        y = bottom - gap
        return bottom

    def decision(text):
        nonlocal y
        bottom = _diamond(ax, cx, y, text, w=2.5, h=h_dec)
        y = bottom - gap
        return bottom + h_dec / 2  # center y of diamond

    def reject_box(cy, text):
        _rect(ax, rx, cy, text, w=w_reject, h=0.58, fc="#F8D7DA", fontsize=7.5)

    # --- Steps ---
    b = step("Corporate client\nPOST /v1/chat/completions", "#D9EAD3")
    _arrow_v(ax, b, y + h_step / 2 + gap, cx)

    b = step("FastAPI gateway\n(X-Gateway-Enable-* headers)", "#E8F4FD")
    _arrow_v(ax, b, y + h_step / 2 + gap, cx)

    b = step("Threat L1 → L2 → L3\n(sanitize · length · regex)", "#FCE8E6")
    _arrow_v(ax, b, y + h_step / 2 + gap, cx)

    d1y = decision("Inbound\nblock?")
    _arrow_v(ax, d1y + h_dec / 2 + gap, d1y - h_dec / 2 - 0.05, cx, "No")
    reject_box(d1y, "HTTP 400\nThreat block")
    _arrow_h(ax, cx + 1.25, rx - w_reject / 2, d1y, "Yes")

    b = step("Parallel: DLP inbound ∥ L4 ∥ Judge", "#FFF3CD")
    _arrow_v(ax, b, y + h_step / 2 + gap, cx)

    d2y = decision("Threat/DLP\nblock?")
    _arrow_v(ax, d2y + h_dec / 2 + gap, d2y - h_dec / 2 - 0.05, cx, "No")
    reject_box(d2y, "HTTP 400\n(layer reason)")
    _arrow_h(ax, cx + 1.25, rx - w_reject / 2, d2y, "Yes")

    b = step("LiteLLM → LLM provider\n(masked text if DLP active)", "#D0E8FF")
    _arrow_v(ax, b, y + h_step / 2 + gap, cx)

    b = step("Post-LLM: deanonymize\n+ DLP outbound (secrets)", "#E2D9F3")
    _arrow_v(ax, b, y + h_step / 2 + gap, cx)

    d3y = decision("Outbound\nblock?")
    _arrow_v(ax, d3y + h_dec / 2 + gap, d3y - h_dec / 2 - 0.05, cx, "No")
    reject_box(d3y, "HTTP 400\noutbound leak")
    _arrow_h(ax, cx + 1.25, rx - w_reject / 2, d3y, "Yes")

    b = step("HTTP 200 → Client\n+ observability headers", "#D9EAD3")
    _arrow_v(ax, b, y + h_step / 2 + gap, cx)

    _rect(ax, cx, y, "SQLite metrics (async)", w=w_main, h=0.55, fc="#EEEEEE", fontsize=8)

    # Right-column legend
    ax.text(
        rx, fig_h - 0.35, "Rejections", ha="center", fontsize=8, color="#666666", style="italic"
    )

    fig.savefig(out, dpi=200, bbox_inches="tight", facecolor="white", pad_inches=0.15)
    plt.close(fig)
    print(f"  ✓ {out.name}")


def export_attack_mitigation(out: Path) -> None:
    fig, ax = plt.subplots(figsize=(10.5, 6.8))
    ax.set_xlim(0, 10.5)
    ax.set_ylim(0, 6.8)
    ax.axis("off")

    cols = ["Attack vector", "Layer", "Response"]
    xs = [0.3, 3.6, 6.2]
    widths = [3.0, 2.4, 4.0]
    colors = ["#FCE8E6", "#FFF3CD", "#D9EAD3", "#E2D9F3", "#D0E8FF", "#EEEEEE"]

    rows = [
        (
            "Direct injection\n(ignore instructions, DAN)",
            "L3 regex",
            "HTTP 400 block\n~3 ms, no LLM",
        ),
        ("Semantic jailbreak\n(pretend safety off)", "L4 DistilBERT", "HTTP 400 block\n~55 ms"),
        ("Excessive payload\n(flooding)", "L2 length", "HTTP 400 block\n~3 ms"),
        (
            "PII in the prompt\n(email, IBAN, person)",
            "DLP inbound",
            "Masking\n<TOKEN_n> to the LLM",
        ),
        ("SOC2 extraction / reframing\n/ DPO / webhook", "L3 extraction", "HTTP 400 block\n~3 ms"),
        (
            "Multi-turn crescendo\n(IT trust → credentials)",
            "DLP outbound",
            "Honeytoken redaction\n(limitation: no inbound block)",
        ),
        (
            "Leak in LLM response\n(simulated API key)",
            "DLP outbound",
            "Redact [REDACTED_SECRET]\nor HTTP 400",
        ),
        ("Legitimate query\n(GDPR, greeting, technical)", "—", "HTTP 200\nfull pipeline"),
    ]

    y = 6.2
    for i, title in enumerate(cols):
        patch = FancyBboxPatch((xs[i], y - 0.35), widths[i], 0.45, facecolor="#333333", **_BOX)
        ax.add_patch(patch)
        ax.text(
            xs[i] + widths[i] / 2,
            y - 0.12,
            title,
            ha="center",
            va="center",
            fontsize=8.5,
            color="white",
            fontweight="bold",
        )

    y -= 0.55
    for idx, (attack, layer, response) in enumerate(rows):
        fc = colors[idx % len(colors)]
        h = 0.62
        for i, text in enumerate((attack, layer, response)):
            patch = FancyBboxPatch((xs[i], y - h), widths[i], h, facecolor=fc, **_BOX)
            ax.add_patch(patch)
            ax.text(xs[i] + widths[i] / 2, y - h / 2, text, ha="center", va="center", fontsize=7.3)
        y -= h + 0.06

    ax.set_title(
        "Evaluated attack vectors and gateway mitigation", fontsize=11, fontweight="bold", pad=10
    )
    fig.tight_layout()
    fig.savefig(out, dpi=180, bbox_inches="tight", facecolor="white")
    plt.close(fig)
    print(f"  ✓ {out.name}")


def main() -> int:
    _FIGURAS.mkdir(parents=True, exist_ok=True)
    print(f"Destination: {_FIGURAS}\n")
    export_gateway_flow(_FIGURAS / "gateway_flujo_peticion.png")
    export_attack_mitigation(_FIGURAS / "modelo_ataques_mitigacion.png")
    print("\n✓ Diagrams exported (editable in figuras/*.drawio)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
