#!/usr/bin/env python3
"""
Exports PNG charts and captures for the master's thesis LaTeX document.

Usage (from the repo root):
    python scripts/export_memoria_figures.py
    python scripts/export_memoria_figures.py --compare-report eval_output/compare/20260624_082342/report.json
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict

_ROOT = Path(__file__).resolve().parents[1]
_FIGURAS = Path(
    "/Users/marcosmartin/Desktop/TFM/Plantilla latex/Plantilla LATEX TFE TFM UNIR/figuras"
)
_DEFAULT_COMPARE = _ROOT / "eval_output/compare/20260624_082342/report.json"
_MAYO_RESULTS = _ROOT / "eval_output/20260519_125157/results.json"


def _ensure_figuras() -> Path:
    _FIGURAS.mkdir(parents=True, exist_ok=True)
    return _FIGURAS


def _write_png(figuras: Path, name: str, data: bytes) -> Path:
    out = figuras / name
    out.write_bytes(data)
    print(f"  ✓ {out.name}")
    return out


def _export_mayo_campaign(figuras: Path) -> int:
    """May 2026 campaign charts → latencia_por_caso.png, etc."""
    if not _MAYO_RESULTS.is_file():
        print("⚠ No May campaign:", _MAYO_RESULTS)
        return 0

    charts_dir = _ROOT / "eval_output/_memoria_export_mayo"
    charts_dir.mkdir(parents=True, exist_ok=True)
    worker = _ROOT / "scripts/eval/chart_matplotlib.py"
    proc = subprocess.run(
        [sys.executable, str(worker), str(_MAYO_RESULTS), str(charts_dir)],
        capture_output=True,
        text=True,
        cwd=str(_ROOT),
    )
    if proc.returncode != 0:
        print("⚠ chart_matplotlib failed:", (proc.stderr or proc.stdout)[:300])
        return 0

    n = 0
    for name in ("latencia_por_caso", "bloqueos_por_motivo", "tasa_exito"):
        src = charts_dir / f"{name}.png"
        if src.is_file():
            _write_png(figuras, f"{name}.png", src.read_bytes())
            n += 1
    return n


def _load_compare_report(path: Path) -> Dict[str, Any]:
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _export_compare_charts(figuras: Path, report_path: Path) -> int:
    """June 2026 comparative evaluation charts."""
    if str(_ROOT) not in sys.path:
        sys.path.insert(0, str(_ROOT))

    from dashboard.eval_charts import (
        COLOR_FAIL,
        COLOR_SKIP,
        baseline_vs_protected_latency_spec,
        case_latency_protected_spec,
        category_case_counts_spec,
        category_pass_rate_spec,
    )
    from dashboard.metrics_charts import BarChartSpec, COLOR_OK, build_horizontal_bar_png

    report = _load_compare_report(report_path)
    mapping = {
        "eval_pass_rate_by_category": "compare_pass_rate_categoria.png",
        "eval_pass_count_by_category": "compare_pass_count_categoria.png",
        "eval_latency_baseline_vs_protected": "compare_latencia_baseline_vs_protegido.png",
        "eval_latency_protected": "compare_latencia_por_caso.png",
    }

    specs = [
        category_pass_rate_spec(report),
        category_case_counts_spec(report),
        baseline_vs_protected_latency_spec(report),
        case_latency_protected_spec(report),
    ]
    n = 0
    for spec in specs:
        if spec is None:
            continue
        png = build_horizontal_bar_png(spec)
        if not png:
            continue
        fname = mapping.get(spec.chart_id, f"{spec.chart_id}.png")
        _write_png(figuras, fname, png)
        n += 1

    # Global PASS/FAIL summary (15/16)
    summary = report.get("summary") or {}
    passed = int(summary.get("passed") or 0)
    failed = int(summary.get("failed") or 0)
    skipped = int(summary.get("skipped") or 0)

    spec = BarChartSpec(
        chart_id="eval_global_pass_fail",
        title="Global comparative evaluation result (Jun 2026)",
        subtitle=f"Model { (report.get('meta') or {}).get('model', '—') }",
        labels=["PASS", "FAIL", "Skipped"],
        values=[float(passed), float(failed), float(skipped)],
        colors=[COLOR_OK, COLOR_FAIL, COLOR_SKIP],
        unit="n",
    )
    png = build_horizontal_bar_png(spec)
    if png:
        _write_png(figuras, "compare_resumen_global.png", png)
        n += 1

    return n


def _export_metrics_charts(figuras: Path) -> int:
    """Metrics from the local SQLite database."""
    if str(_ROOT) not in sys.path:
        sys.path.insert(0, str(_ROOT))

    from app.core.database import fetch_metrics_history, fetch_metrics_summary
    from dashboard.metrics_charts import build_horizontal_bar_png
    from dashboard.metrics_report import normalize_metrics_summary
    from dashboard.metrics_view import (
        _blocks_count_chart_spec,
        _outcome_chart_spec,
        _phase_chart_spec,
    )

    db = _ROOT / "data/metrics.db"
    if not db.is_file():
        print("⚠ No metrics.db")
        return 0

    summary = normalize_metrics_summary(
        fetch_metrics_summary(db), fetch_metrics_history(db_path=db, limit=200)
    )
    if not summary.get("total_requests"):
        print("⚠ metrics.db empty")
        return 0

    specs = [
        (_phase_chart_spec(summary), "metricas_latencia_por_capa.png"),
        (_outcome_chart_spec(summary), "metricas_latencia_por_tipo.png"),
        (_blocks_count_chart_spec(summary), "metricas_bloqueos_motivo.png"),
    ]
    n = 0
    for spec, fname in specs:
        if spec is None:
            continue
        png = build_horizontal_bar_png(spec)
        if png:
            _write_png(figuras, fname, png)
            n += 1
    return n


def _screenshot_html(figuras: Path, html_name: str, png_name: str, *, width: int = 1200) -> bool:
    """Capture static HTML with Playwright."""
    html_path = figuras / html_name
    if not html_path.is_file():
        return False
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("⚠ Playwright unavailable for HTML captures")
        return False

    out = figuras / png_name
    file_url = html_path.resolve().as_uri()
    try:
        with sync_playwright() as p:
            browser = p.chromium.launch()
            page = browser.new_page(viewport={"width": width, "height": 900})
            page.goto(file_url, wait_until="networkidle")
            page.screenshot(path=str(out), full_page=True)
            browser.close()
    except Exception as exc:
        print(f"  ⚠ Capture {html_name} skipped: {exc.__class__.__name__}")
        return False
    print(f"  ✓ {png_name} (HTML capture)")
    return True


def _regenerate_html_if_gateway() -> None:
    """Regenerate demo HTML if the gateway responds."""
    gen = _ROOT / "scripts/generate_figure_html.py"
    if not gen.is_file():
        return
    try:
        import urllib.request

        urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=3)
    except OSError:
        print("ℹ Gateway not active; using existing HTML in figuras/")
        return
    subprocess.run([sys.executable, str(gen)], cwd=str(_ROOT), check=False)


def _export_ui_screenshots(figuras: Path) -> int:
    _regenerate_html_if_gateway()
    pairs = [
        ("playground-streamlit.html", "captura_playground.png"),
        ("metricas-historicas.html", "captura_metricas.png"),
        ("bloqueo-threat.html", "captura_bloqueo_threat.png"),
        ("dlp-enmascarado.html", "captura_dlp_enmascarado.png"),
        ("eval_report.html", "captura_eval_dashboard.png"),
    ]
    n = 0
    for html, png in pairs:
        if _screenshot_html(figuras, html, png):
            n += 1
    return n


def main() -> int:
    parser = argparse.ArgumentParser(description="Exports PNG figures for the LaTeX thesis.")
    parser.add_argument(
        "--compare-report",
        type=Path,
        default=_DEFAULT_COMPARE,
        help="report.json from run_controls_compare",
    )
    parser.add_argument("--no-screenshots", action="store_true", help="Skip HTML captures")
    args = parser.parse_args()

    figuras = _ensure_figuras()
    print(f"Destination: {figuras}\n")

    print("▶ May 2026 campaign (historical)")
    n_mayo = _export_mayo_campaign(figuras)

    print("\n▶ June 2026 comparative evaluation")
    if args.compare_report.is_file():
        n_compare = _export_compare_charts(figuras, args.compare_report)
    else:
        print("⚠ No report.json:", args.compare_report)
        n_compare = 0

    print("\n▶ Operational metrics (SQLite)")
    n_metrics = _export_metrics_charts(figuras)

    n_ui = 0
    if not args.no_screenshots:
        print("\n▶ Interface captures (HTML → PNG)")
        n_ui = _export_ui_screenshots(figuras)

    total = n_mayo + n_compare + n_metrics + n_ui
    print(f"\n✓ Exported {total} figures in {figuras}")
    return 0 if total else 1


if __name__ == "__main__":
    raise SystemExit(main())
