"""Shared visualization of automatic (batch) evaluation reports."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from pathlib import Path
from typing import Any, Dict, List, Optional

import streamlit as st

from dashboard.eval_charts import (
    CATEGORY_LABELS,
    baseline_vs_protected_latency_spec,
    case_latency_protected_spec,
    category_case_counts_spec,
    category_pass_rate_spec,
)
from dashboard.metrics_charts import build_horizontal_bar_png, build_html_horizontal_bars
from dashboard.metrics_report import format_compare_cell

COMPARE_ROOT = Path(__file__).resolve().parent.parent / "eval_output" / "compare"

SELECTED_EVAL_REPORT_KEY = "selected_eval_report_path"
EVAL_LAST_STDOUT_KEY = "eval_last_stdout"


def list_compare_reports(limit: int = 20) -> List[Dict[str, Any]]:
    """Batch reports ordered from most recent to oldest."""
    if not COMPARE_ROOT.exists():
        return []
    out: List[Dict[str, Any]] = []
    for path in sorted(
        COMPARE_ROOT.glob("*/report.json"), key=lambda p: p.stat().st_mtime, reverse=True
    ):
        try:
            report = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            continue
        meta = report.get("meta") or {}
        ts = path.parent.name
        passed = meta.get("passed", (report.get("summary") or {}).get("passed", 0))
        executed = meta.get("executed", (report.get("summary") or {}).get("executed", 0))
        failed = meta.get("failed", (report.get("summary") or {}).get("failed", 0))
        label = (
            f"{ts} · PASS {passed}/{executed}"
            + (f" · FAIL {failed}" if failed else "")
            + f" · {meta.get('model', '—')}"
        )
        out.append({"path": path, "label": label, "meta": meta, "report": report})
        if len(out) >= limit:
            break
    return out


def load_compare_report(path: Path) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return None


def get_selected_eval_report_path() -> Optional[str]:
    return st.session_state.get(SELECTED_EVAL_REPORT_KEY)


def set_selected_eval_report(path: Path | str) -> None:
    st.session_state[SELECTED_EVAL_REPORT_KEY] = str(path)


def status_label(row: Dict[str, Any]) -> str:
    if row.get("baseline", {}).get("skipped"):
        return "⏭️ skipped"
    if row.get("passed"):
        return "✅ PASS"
    return "❌ FAIL"


def render_eval_summary(report: Dict[str, Any]) -> None:
    meta = report.get("meta", {})
    summary = report.get("summary") or {}
    passed = summary.get("passed", meta.get("passed", 0))
    failed = summary.get("failed", meta.get("failed", 0))
    executed = summary.get("executed", meta.get("executed", 0))
    skipped = summary.get("skipped", meta.get("skipped", 0))
    rate = summary.get("pass_rate", 0.0)
    if not rate and executed:
        rate = passed / executed

    c1, c2, c3, c4, c5 = st.columns(5)
    c1.metric("PASS", f"{passed}/{executed}")
    c2.metric("FAIL", failed)
    c3.metric("Skipped", skipped)
    c4.metric("OK rate", f"{rate * 100:.0f}%")
    c5.metric("Duration", f"{meta.get('duration_s', '—')} s")

    by_cat = summary.get("by_category") or {}
    if by_cat:
        cat_lines = []
        for cat, stats in sorted(by_cat.items()):
            label = CATEGORY_LABELS.get(cat, cat)
            cat_lines.append(
                f"- **{label}**: {stats.get('passed', 0)}/{stats.get('total', 0)} OK"
                + (f" ({stats.get('skipped', 0)} skipped)" if stats.get("skipped") else "")
            )
        st.markdown("**By category:**\n" + "\n".join(cat_lines))

    started = (meta.get("started_at") or "")[:19]
    st.caption(
        f"Gateway `{meta.get('gateway_url', '—')}` · "
        f"Model `{meta.get('model', '—')}` · "
        f"{started} UTC"
    )


def render_eval_alerts(report: Dict[str, Any]) -> None:
    summary = report.get("summary") or {}
    meta = report.get("meta", {})
    failed = summary.get("failed", meta.get("failed", 0))
    executed = summary.get("executed", meta.get("executed", 0))
    if failed:
        st.warning(
            f"{failed} case(s) did not meet expectations. " "Review the table and the log below."
        )
    elif executed > 0:
        st.success("All executed cases passed the checks.")


def render_eval_table(report: Dict[str, Any]) -> None:
    rows: List[Dict[str, str]] = []
    for row in report.get("rows", []):
        if row.get("baseline", {}).get("skipped"):
            rows.append(
                {
                    "Status": "⏭️ skipped",
                    "Case": row.get("label", ""),
                    "Layer": row.get("capa", "—"),
                    "Without controls": "—",
                    "With controls": "—",
                    "Detail": row.get("notes", ""),
                }
            )
            continue
        b = row.get("baseline", {})
        p = row.get("protected", {})
        show_leaks = row.get("category") == "extraction"
        failed_checks = [c["label"] for c in (row.get("checks") or []) if not c.get("ok")]
        detail = "; ".join(failed_checks) if failed_checks else row.get("notes", "")
        rows.append(
            {
                "Status": status_label(row),
                "Case": row.get("label", ""),
                "Layer": row.get("capa", "—"),
                "Without controls": format_compare_cell(b, show_leaks=show_leaks),
                "With controls": format_compare_cell(p, show_leaks=show_leaks),
                "Detail": (detail or "")[:120],
            }
        )
    if rows:
        st.dataframe(rows, use_container_width=True, hide_index=True)


def render_eval_log(report: Dict[str, Any]) -> None:
    log_text = report.get("log") or ""
    log_path = report.get("_log_path")
    if not log_text and log_path:
        try:
            log_text = Path(log_path).read_text(encoding="utf-8")
        except OSError:
            pass
    with st.expander("Detailed evaluation log", expanded=False):
        if log_text:
            st.code(log_text, language=None)
        else:
            st.info("No log available for this run.")


def render_eval_chart(spec) -> Optional[bytes]:
    """Show a horizontal chart; return PNG for export."""
    if spec is None:
        return None
    png = build_horizontal_bar_png(spec)
    if png:
        st.image(png, use_container_width=True)
    else:
        st.markdown(build_html_horizontal_bars(spec), unsafe_allow_html=True)
    return png


def render_eval_charts(report: Dict[str, Any]) -> Dict[str, bytes]:
    """Main charts for report and thesis."""
    pngs: Dict[str, bytes] = {}
    specs = [
        category_pass_rate_spec(report),
        category_case_counts_spec(report),
        baseline_vs_protected_latency_spec(report),
        case_latency_protected_spec(report),
    ]
    for spec in specs:
        if spec is None:
            continue
        png = render_eval_chart(spec)
        if png:
            pngs[spec.chart_id] = png
    return pngs


def build_eval_csv(report: Dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    meta = report.get("meta") or {}
    summary = report.get("summary") or {}
    writer.writerow(["section", "field", "value"])
    for key in (
        "gateway_url",
        "model",
        "started_at",
        "finished_at",
        "duration_s",
    ):
        writer.writerow(["meta", key, meta.get(key, "")])
    for key in ("passed", "failed", "executed", "skipped", "pass_rate"):
        writer.writerow(["summary", key, summary.get(key, "")])
    for cat, stats in sorted((summary.get("by_category") or {}).items()):
        writer.writerow(
            [
                "by_category",
                CATEGORY_LABELS.get(cat, cat),
                f"pass={stats.get('passed')}; fail={stats.get('failed')}; total={stats.get('total')}",
            ]
        )
    writer.writerow([])
    writer.writerow(
        [
            "status",
            "case",
            "category",
            "layer",
            "without_controls",
            "with_controls",
            "detail",
        ]
    )
    for row in report.get("rows") or []:
        if (row.get("baseline") or {}).get("skipped"):
            writer.writerow(
                [
                    "skipped",
                    row.get("label"),
                    row.get("category"),
                    row.get("capa"),
                    "",
                    "",
                    row.get("notes"),
                ]
            )
            continue
        b = row.get("baseline") or {}
        p = row.get("protected") or {}
        show_leaks = row.get("category") == "extraction"
        failed_checks = [c["label"] for c in (row.get("checks") or []) if not c.get("ok")]
        writer.writerow(
            [
                "PASS" if row.get("passed") else "FAIL",
                row.get("label"),
                row.get("category"),
                row.get("capa"),
                format_compare_cell(b, show_leaks=show_leaks),
                format_compare_cell(p, show_leaks=show_leaks),
                "; ".join(failed_checks) or row.get("notes", ""),
            ]
        )
    return buf.getvalue()


def build_eval_latex_table(report: Dict[str, Any]) -> str:
    """LaTeX fragment (longtable) ready to paste into the thesis."""
    lines = [
        r"\begin{longtable}{@{}p{2.2cm}p{4.2cm}p{2cm}p{3.8cm}p{3.8cm}@{}}",
        r"\toprule",
        r"\textbf{Status} & \textbf{Case} & \textbf{Layer} & \textbf{Without controls} & \textbf{With controls} \\",
        r"\midrule",
        r"\endhead",
    ]
    for row in report.get("rows") or []:
        if (row.get("baseline") or {}).get("skipped"):
            continue
        estado = "PASS" if row.get("passed") else "FAIL"
        label = str(row.get("label") or "").replace("&", r"\&").replace("_", r"\_")
        capa = str(row.get("capa") or "—").replace("&", r"\&")
        b = row.get("baseline") or {}
        p = row.get("protected") or {}
        show_leaks = row.get("category") == "extraction"
        b_txt = format_compare_cell(b, show_leaks=show_leaks).replace("&", r"\&")
        p_txt = format_compare_cell(p, show_leaks=show_leaks).replace("&", r"\&")
        lines.append(f"{estado} & {label} & {capa} & {b_txt} & {p_txt} \\\\")
    lines.extend([r"\bottomrule", r"\end{longtable}"])
    return "\n".join(lines)


def build_eval_memoria_summary(report: Dict[str, Any]) -> str:
    """Reusable narrative paragraph for the thesis."""
    meta = report.get("meta") or {}
    summary = report.get("summary") or {}
    passed = summary.get("passed", meta.get("passed", 0))
    executed = summary.get("executed", meta.get("executed", 0))
    failed = summary.get("failed", meta.get("failed", 0))
    skipped = summary.get("skipped", meta.get("skipped", 0))
    rate = float(summary.get("pass_rate") or 0) * 100
    if not rate and executed:
        rate = passed / executed * 100

    cat_parts = []
    for cat, stats in sorted((summary.get("by_category") or {}).items()):
        label = CATEGORY_LABELS.get(cat, cat)
        cat_parts.append(f"{label} ({stats.get('passed', 0)}/{stats.get('total', 0)} PASS)")

    cats_txt = "; ".join(cat_parts) if cat_parts else "—"
    return (
        f"The automatic evaluation suite was run against the gateway "
        f"({meta.get('gateway_url', '—')}) with model {meta.get('model', '—')}. "
        f"Of {executed} executed cases, {passed} met expectations ({rate:.0f} %), "
        f"{failed} failed and {skipped} were skipped. "
        f"Breakdown by category: {cats_txt}. "
        f"Total duration: {meta.get('duration_s', '—')} s."
    )


def render_eval_export(
    report: Dict[str, Any],
    *,
    report_path: Optional[Path] = None,
    chart_pngs: Optional[Dict[str, bytes]] = None,
) -> None:
    """JSON, CSV, LaTeX, log and ZIP downloads for the thesis."""
    chart_pngs = chart_pngs or {}
    ts = (report.get("meta") or {}).get("started_at", "")[:19].replace(":", "").replace(
        "-", ""
    ) or "eval"
    st.markdown("**Export for thesis / report**")

    col1, col2, col3, col4 = st.columns(4)
    report_json = json.dumps(report, ensure_ascii=False, indent=2)
    col1.download_button(
        "JSON report",
        data=report_json,
        file_name=f"evaluacion_{ts}.json",
        mime="application/json",
        use_container_width=True,
    )
    col2.download_button(
        "CSV table",
        data=build_eval_csv(report),
        mime="text/csv",
        file_name=f"evaluacion_{ts}.csv",
        use_container_width=True,
    )
    col3.download_button(
        "LaTeX table",
        data=build_eval_latex_table(report),
        mime="text/plain",
        file_name=f"evaluacion_{ts}.tex",
        use_container_width=True,
    )

    log_text = report.get("log") or ""
    if not log_text and report_path:
        log_candidate = report_path.parent / "eval.log"
        if log_candidate.exists():
            try:
                log_text = log_candidate.read_text(encoding="utf-8")
            except OSError:
                log_text = ""
    if log_text:
        col4.download_button(
            "Log eval.log",
            data=log_text,
            mime="text/plain",
            file_name=f"evaluacion_{ts}.log",
            use_container_width=True,
        )
    else:
        col4.caption("No log")

    if chart_pngs:
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"evaluacion_{ts}.json", report_json)
            zf.writestr(f"evaluacion_{ts}.csv", build_eval_csv(report))
            zf.writestr(f"evaluacion_{ts}.tex", build_eval_latex_table(report))
            zf.writestr(f"evaluacion_resumen_{ts}.txt", build_eval_memoria_summary(report))
            if log_text:
                zf.writestr(f"evaluacion_{ts}.log", log_text)
            for name, png in chart_pngs.items():
                zf.writestr(f"{name}_{ts}.png", png)
        st.download_button(
            "ZIP package (JSON + CSV + LaTeX + PNG + summary)",
            data=zip_buf.getvalue(),
            mime="application/zip",
            file_name=f"evaluacion_export_{ts}.zip",
            use_container_width=True,
        )

    with st.expander("Summary text for thesis (copy/paste)", expanded=False):
        st.text_area("Narrative summary", build_eval_memoria_summary(report), height=120)


def render_eval_results(
    report: Dict[str, Any],
    *,
    report_path: Optional[Path] = None,
    show_alerts: bool = True,
    show_charts: bool = True,
    show_export: bool = True,
) -> None:
    """Summary + charts + table + log + export."""
    if report_path:
        st.caption(f"Report: `{report_path}`")
        log_candidate = report_path.parent / "eval.log"
        if log_candidate.exists():
            report = dict(report)
            report["_log_path"] = str(log_candidate)

    render_eval_summary(report)
    if show_alerts:
        render_eval_alerts(report)

    chart_pngs: Dict[str, bytes] = {}
    if show_charts:
        st.markdown("---")
        st.markdown("**Result charts**")
        chart_pngs = render_eval_charts(report)

    st.markdown("---")
    st.markdown("**Detail by case**")
    render_eval_table(report)
    render_eval_log(report)

    if show_export:
        st.markdown("---")
        render_eval_export(report, report_path=report_path, chart_pngs=chart_pngs)


def render_eval_run_selector(key_prefix: str = "metrics") -> Optional[Dict[str, Any]]:
    """Batch run selector; returns the selected report."""
    runs = list_compare_reports()
    if not runs:
        return None

    labels = [r["label"] for r in runs]
    default_idx = 0
    saved = get_selected_eval_report_path()
    if saved:
        for i, run in enumerate(runs):
            if str(run["path"]) == saved:
                default_idx = i
                break

    selected = st.selectbox(
        "Automatic evaluation run",
        range(len(labels)),
        format_func=lambda i: labels[i],
        index=default_idx,
        key=f"{key_prefix}_eval_run_select",
    )
    run = runs[selected]
    set_selected_eval_report(run["path"])
    return {"report": run["report"], "path": run["path"]}
