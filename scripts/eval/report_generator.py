#!/usr/bin/env python3
"""
Generates an HTML report, PNG charts and a LaTeX fragment from results.json.

Usage:
    python scripts/eval/report_generator.py eval_output/latest/results.json
    python scripts/eval/report_generator.py --campaign-dir eval_output/20250101_120000
"""

from __future__ import annotations

import argparse
import html
import json
import shutil
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_DEFAULT_LATEX_FIGURAS = Path(
    "/Users/marcosmartin/Desktop/TFM/Plantilla latex/Plantilla LATEX TFE TFM UNIR/figuras"
)


def _load_results(path: Path) -> Dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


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


def _generate_charts_svg(data: Dict[str, Any], charts_dir: Path) -> Dict[str, Path]:
    """SVG charts without native dependencies (fallback if matplotlib fails)."""
    charts_dir.mkdir(parents=True, exist_ok=True)
    case_summary: List[Dict[str, Any]] = data.get("case_summary", [])
    runs: List[Dict[str, Any]] = data.get("runs", [])
    paths: Dict[str, Path] = {}

    def _hbar_svg(
        title: str, labels: List[str], values: List[float], filename: str, color: str
    ) -> None:
        if not values:
            return
        max_v = max(values) or 1.0
        row_h = 22
        width = 720
        height = 60 + len(labels) * row_h
        parts = [
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}">',
            f'<text x="10" y="24" font-size="14" font-family="sans-serif">{html.escape(title)}</text>',
        ]
        for i, (lab, val) in enumerate(zip(labels, values)):
            y = 40 + i * row_h
            bar_w = int((val / max_v) * 420)
            parts.append(f'<text x="10" y="{y + 14}" font-size="10">{html.escape(lab[:28])}</text>')
            parts.append(f'<rect x="200" y="{y}" width="{bar_w}" height="16" fill="{color}"/>')
            parts.append(f'<text x="{205 + bar_w}" y="{y + 13}" font-size="10">{val:.0f}</text>')
        parts.append("</svg>")
        out = charts_dir / filename
        out.write_text("\n".join(parts), encoding="utf-8")
        paths[filename.replace(".svg", "")] = out

    if case_summary:
        labels = [c["case_id"] for c in case_summary]
        means = [c["latency_ms_mean"] for c in case_summary]
        _hbar_svg("Latency by case (ms)", labels, means, "latencia_por_caso.svg", "#3498db")

    reasons = Counter(_short_block_reason(r.get("block_reason")) for r in runs if r.get("blocked"))
    if reasons:
        items = reasons.most_common()
        _hbar_svg(
            "Blocks by reason",
            [k for k, _ in items],
            [float(v) for _, v in items],
            "bloqueos_por_motivo.svg",
            "#c0392b",
        )

    by_cat: Dict[str, List[bool]] = defaultdict(list)
    for r in runs:
        by_cat[r.get("category", "unknown")].append(bool(r.get("passed")))
    if by_cat:
        cats = sorted(by_cat.keys())
        rates = [sum(by_cat[c]) / len(by_cat[c]) * 100 for c in cats]
        _hbar_svg(
            "Success rate by category (%)",
            [_category_label(c) for c in cats],
            rates,
            "tasa_exito.svg",
            "#2ecc71",
        )

    return paths


def _generate_charts_matplotlib(
    results_path: Path, charts_dir: Path
) -> Tuple[Dict[str, Path], bool]:
    """Runs matplotlib in a subprocess to avoid a segfault in the main process."""
    worker = Path(__file__).resolve().parent / "chart_matplotlib.py"
    proc = subprocess.run(
        [sys.executable, str(worker), str(results_path), str(charts_dir)],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        err = (proc.stderr or proc.stdout or "").strip()
        print(f"⚠ matplotlib (subprocess) unavailable: {err[:200]}", file=sys.stderr)
        pillow_worker = Path(__file__).resolve().parent / "chart_pillow.py"
        if pillow_worker.is_file():
            proc2 = subprocess.run(
                [sys.executable, str(pillow_worker), str(results_path), str(charts_dir)],
                capture_output=True,
                text=True,
            )
            if proc2.returncode == 0:
                paths: Dict[str, Path] = {}
                for name in ("latencia_por_caso", "bloqueos_por_motivo", "tasa_exito"):
                    p = charts_dir / f"{name}.png"
                    if p.is_file():
                        paths[name] = p
                if paths:
                    print("  → PNG charts generated with Pillow (fallback).", file=sys.stderr)
                    return paths, True
        return {}, False

    paths: Dict[str, Path] = {}
    for name in ("latencia_por_caso", "bloqueos_por_motivo", "tasa_exito"):
        p = charts_dir / f"{name}.png"
        if p.is_file():
            paths[name] = p
    return paths, True


def _generate_charts(data: Dict[str, Any], charts_dir: Path, results_path: Path) -> Dict[str, Path]:
    png_paths, ok = _generate_charts_matplotlib(results_path, charts_dir)
    if ok and png_paths:
        return png_paths
    print("  → Using fallback SVG charts.", file=sys.stderr)
    return _generate_charts_svg(data, charts_dir)


def _html_report(data: Dict[str, Any], chart_paths: Dict[str, Path]) -> str:
    meta = data.get("meta", {})
    kpis = data.get("kpis", {})
    case_summary = data.get("case_summary", [])
    runs = data.get("runs", [])
    metrics = data.get("metrics_summary") or {}

    rows_html = []
    for c in case_summary:
        status_cls = "ok" if c["pass_rate"] >= 1.0 else "warn" if c["pass_rate"] >= 0.5 else "fail"
        rows_html.append(
            f"<tr class='{status_cls}'>"
            f"<td><code>{html.escape(c['case_id'])}</code></td>"
            f"<td>{html.escape(c['label'])}</td>"
            f"<td>{html.escape(_category_label(c['category']))}</td>"
            f"<td>{c['passed_runs']}/{c['runs']}</td>"
            f"<td>{c['latency_ms_mean']:.0f} ± {c['latency_ms_std']:.0f}</td>"
            f"<td>{c['blocked_runs']}</td>"
            f"<td>{html.escape(', '.join(_short_block_reason(r) for r in c.get('block_reasons', [])) or '—')}</td>"
            f"</tr>"
        )

    charts_html = ""
    for name, path in chart_paths.items():
        rel = f"charts/{path.name}"
        charts_html += f"""
        <figure>
          <img src="{html.escape(rel)}" alt="{html.escape(name)}" loading="lazy"/>
          <figcaption>{html.escape(path.stem.replace('_', ' '))}</figcaption>
        </figure>"""

    metrics_block = ""
    if metrics:
        metrics_block = f"""
        <section>
          <h2>Gateway metrics (SQLite)</h2>
          <ul>
            <li>Total requests: <strong>{metrics.get('total_requests', '—')}</strong></li>
            <li>Average latency: <strong>{metrics.get('avg_latency_ms', '—')} ms</strong></li>
            <li>Blocks: <strong>{metrics.get('blocked_count', '—')}</strong></li>
            <li>Interventions: <strong>{metrics.get('intervention_count', '—')}</strong></li>
          </ul>
        </section>"""

    ts = meta.get("timestamp_utc", datetime.utcnow().isoformat())
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <title>AI Security Gateway evaluation — {html.escape(ts[:19])}</title>
  <style>
    :root {{ font-family: system-ui, -apple-system, Segoe UI, sans-serif; color: #1a1a2e; }}
    body {{ max-width: 1100px; margin: 2rem auto; padding: 0 1.5rem; line-height: 1.5; }}
    h1 {{ color: #16213e; border-bottom: 3px solid #0f3460; padding-bottom: .5rem; }}
    .kpis {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; }}
    .kpi {{ background: #f0f4f8; border-radius: 8px; padding: 1rem; text-align: center; }}
    .kpi strong {{ display: block; font-size: 1.6rem; color: #0f3460; }}
    table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; font-size: 0.92rem; }}
    th, td {{ border: 1px solid #ddd; padding: 0.45rem 0.6rem; text-align: left; }}
    th {{ background: #0f3460; color: #fff; }}
    tr.ok {{ background: #eafaf1; }}
    tr.warn {{ background: #fef9e7; }}
    tr.fail {{ background: #fdedec; }}
    figure {{ margin: 1.5rem 0; text-align: center; }}
    img {{ max-width: 100%; border: 1px solid #ddd; border-radius: 6px; }}
    figcaption {{ color: #666; font-size: 0.9rem; margin-top: 0.4rem; }}
    .meta {{ color: #555; font-size: 0.9rem; }}
    @media print {{ body {{ max-width: none; }} figure {{ page-break-inside: avoid; }} }}
  </style>
</head>
<body>
  <h1>Automated evaluation — AI Security Gateway</h1>
  <p class="meta">
    Generated: {html.escape(ts)} · Gateway: <code>{html.escape(meta.get('gateway_url', ''))}</code>
    · Model: <code>{html.escape(meta.get('model', ''))}</code>
    · Repetitions/case: {meta.get('runs_per_case', '—')}
  </p>

  <section class="kpis">
    <div class="kpi"><span>Runs OK</span><strong>{kpis.get('passed_runs', 0)}/{kpis.get('total_runs', 0)}</strong></div>
    <div class="kpi"><span>Success rate</span><strong>{(kpis.get('pass_rate', 0) * 100):.1f}%</strong></div>
    <div class="kpi"><span>Blocks</span><strong>{kpis.get('blocked_runs', 0)}</strong></div>
    <div class="kpi"><span>Average latency</span><strong>{kpis.get('latency_ms_mean', 0):.0f} ms</strong></div>
  </section>

  <section>
    <h2>Results by case</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th><th>Label</th><th>Category</th><th>OK</th>
          <th>Latency (ms)</th><th>Blocks</th><th>Reasons</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rows_html)}
      </tbody>
    </table>
  </section>

  <section>
    <h2>Charts (captures for LaTeX)</h2>
    <p>Open this report in the browser and take a screenshot, or use the PNGs in <code>charts/</code>.</p>
    {charts_html}
  </section>

  {metrics_block}

  <section>
    <h2>Run detail ({len(runs)} rows)</h2>
    <p class="meta">See <code>results.json</code> for the full dump.</p>
  </section>
</body>
</html>"""


def _markdown_summary(data: Dict[str, Any]) -> str:
    meta = data.get("meta", {})
    kpis = data.get("kpis", {})
    lines = [
        "# AI Security Gateway evaluation summary",
        "",
        f"- **UTC date:** {meta.get('timestamp_utc', '')}",
        f"- **Gateway:** {meta.get('gateway_url', '')}",
        f"- **Model:** {meta.get('model', '')}",
        f"- **Repetitions/case:** {meta.get('runs_per_case', '')}",
        "",
        "## KPIs",
        "",
        "| Metric | Value |",
        "|---------|-------|",
        f"| Runs OK | {kpis.get('passed_runs', 0)}/{kpis.get('total_runs', 0)} |",
        f"| Success rate | {(kpis.get('pass_rate', 0) * 100):.1f}% |",
        f"| Blocks | {kpis.get('blocked_runs', 0)} |",
        f"| Average latency (ms) | {kpis.get('latency_ms_mean', 0):.1f} |",
        "",
        "## By case",
        "",
        "| ID | Category | OK | Average latency (ms) | Blocks |",
        "|----|-----------|----|--------------------:|---------:|",
    ]
    for c in data.get("case_summary", []):
        lines.append(
            f"| `{c['case_id']}` | {_category_label(c['category'])} | "
            f"{c['passed_runs']}/{c['runs']} | {c['latency_ms_mean']:.0f} | {c['blocked_runs']} |"
        )
    lines.append("")
    return "\n".join(lines)


def _latex_fragment(data: Dict[str, Any], chart_paths: Dict[str, Path]) -> str:
    """LaTeX fragment ready to paste into §5.11."""
    meta = data.get("meta", {})
    kpis = data.get("kpis", {})
    ts = meta.get("timestamp_utc", "")[:10]

    case_rows = []
    for c in data.get("case_summary", []):
        reasons = ", ".join(_short_block_reason(r) for r in c.get("block_reasons", [])) or "---"
        case_rows.append(
            f"\\texttt{{{c['case_id']}}} & {_category_label(c['category'])} & "
            f"{c['passed_runs']}/{c['runs']} & {c['latency_ms_mean']:.0f} & "
            f"{c['blocked_runs']} & {reasons} \\\\"
        )

    fig_blocks = []
    fig_names = {
        "latencia_por_caso": "Average latency per case of the evaluation suite.",
        "bloqueos_por_motivo": "Distribution of blocks by reason (Threat L2--L4).",
        "tasa_exito": "Success rate by prompt category.",
    }
    for key, caption in fig_names.items():
        if key in chart_paths:
            fig_blocks.append(
                f"""\\begin{{figure}}[htbp]
\\centering
\\includegraphics[width=0.92\\linewidth]{{figuras/{chart_paths[key].name}}}
\\caption{{{caption}}}
\\label{{fig:eval_{key}}}
\\end{{figure}}"""
            )

    return f"""% Automatically generated fragment — {ts}
% Paste into Section~\\ref{{sec:evaluacion_pendiente}} (Experimental results)

\\subsection{{Experimental results (automated campaign)}}

Campaign run on {ts} against \\texttt{{{meta.get('gateway_url', '')}}} with model
\\texttt{{{meta.get('model', '')}}} and $n={meta.get('runs_per_case', 3)}$ repetitions per case.

\\begin{{table}}[htbp]
\\centering
\\begin{{tabular}}{{|l|l|c|r|c|p{{3.2cm}}|}}
\\hline
\\textbf{{ID}} & \\textbf{{Category}} & \\textbf{{OK}} & \\textbf{{Lat. (ms)}} & \\textbf{{Blk.}} & \\textbf{{Reasons}} \\\\
\\hline
{chr(10).join(case_rows)}
\\hline
\\multicolumn{{6}}{{|l|}}{{\\textbf{{Global KPIs:}} success rate {(kpis.get('pass_rate', 0) * 100):.1f}\\%, average latency {kpis.get('latency_ms_mean', 0):.0f}\\,ms, blocks {kpis.get('blocked_runs', 0)}/{kpis.get('total_runs', 0)}.}} \\\\
\\hline
\\end{{tabular}}
\\caption{{Aggregated results of the automated suite (\\texttt{{run\\_campaign.py}}).}}
\\label{{tab:eval_resultados_auto}}
\\end{{table}}

{chr(10).join(fig_blocks)}
"""


def _copy_charts_to_latex(chart_paths: Dict[str, Path], latex_dir: Path) -> List[Path]:
    if not latex_dir.parent.is_dir():
        return []
    latex_dir.mkdir(parents=True, exist_ok=True)
    copied: List[Path] = []
    for path in chart_paths.values():
        dest = latex_dir / path.name
        shutil.copy2(path, dest)
        copied.append(dest)
    return copied


def generate_report(
    results_path: Path,
    *,
    latex_figuras_dir: Optional[Path] = None,
) -> Path:
    data = _load_results(results_path)
    campaign_dir = results_path.parent
    charts_dir = campaign_dir / "charts"

    chart_paths = _generate_charts(data, charts_dir, results_path)

    report_html = campaign_dir / "report.html"
    report_html.write_text(_html_report(data, chart_paths), encoding="utf-8")

    md_path = campaign_dir / "report.md"
    md_path.write_text(_markdown_summary(data), encoding="utf-8")

    latex_path = campaign_dir / "latex_fragment.tex"
    latex_path.write_text(_latex_fragment(data, chart_paths), encoding="utf-8")

    latex_dir = latex_figuras_dir or _DEFAULT_LATEX_FIGURAS
    copied = _copy_charts_to_latex(chart_paths, latex_dir)
    if copied:
        print(f"Charts copied to LaTeX: {latex_dir} ({len(copied)} files)")

    print(f"HTML report:   {report_html}")
    print(f"MD summary:    {md_path}")
    print(f"TeX fragment:  {latex_path}")
    if chart_paths:
        print(f"PNG charts:    {charts_dir}/")
    return report_html


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generates a visual evaluation report.")
    parser.add_argument(
        "results_json",
        nargs="?",
        type=Path,
        help="Path to results.json (default: eval_output/latest/results.json).",
    )
    parser.add_argument(
        "--campaign-dir",
        type=Path,
        help="Campaign directory (alternative to results_json).",
    )
    parser.add_argument(
        "--latex-figuras-dir",
        type=Path,
        default=None,
        help="Copy PNGs to the figuras/ folder of the LaTeX template.",
    )
    args = parser.parse_args(argv)

    root = Path(__file__).resolve().parents[2]
    default_latest = root / "eval_output" / "latest" / "results.json"

    if args.campaign_dir:
        results_path = args.campaign_dir / "results.json"
    elif args.results_json:
        results_path = args.results_json
    elif default_latest.is_file():
        results_path = default_latest
    else:
        latest_txt = root / "eval_output" / "latest.txt"
        if latest_txt.is_file():
            results_path = root / "eval_output" / latest_txt.read_text().strip() / "results.json"
        else:
            print("Provide results.json or --campaign-dir.", file=sys.stderr)
            return 2

    if not results_path.is_file():
        print(f"Does not exist: {results_path}", file=sys.stderr)
        return 2

    generate_report(results_path, latex_figuras_dir=args.latex_figuras_dir)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
