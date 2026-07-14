"""Streamlit view of the gateway's operational metrics (API /v1/metrics/*)."""

from __future__ import annotations

import csv
import io
import json
import zipfile
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

import httpx
import streamlit as st

from app.core.latency import LATENCY_PHASE_HINTS
from dashboard.gateway_utils import format_block_reason
from dashboard.metrics_charts import (
    COLOR_BLOCKED,
    COLOR_LATENCY,
    BarChartSpec,
    build_horizontal_bar_png,
    build_html_horizontal_bars,
    outcome_bar_color,
)
from dashboard.metrics_report import (
    LATENCY_OUTCOME_HINTS,
    build_attack_report_rows,
    normalize_metrics_summary,
    outcome_label,
    sort_latency_by_outcome,
)

FALLBACK_PHASE_HINTS: Dict[str, str] = {
    "blocked_total": "Blocked requests (Threat/DLP inbound, no LLM)",
    "allowed_total": "Requests that reached the LLM (no per-layer breakdown)",
}

METRICS_HISTORY_LIMIT = 50


def _load_from_api(
    gateway_url: str, limit: int
) -> Tuple[Optional[dict], Optional[List[dict]], Optional[str]]:
    base = gateway_url.rstrip("/")
    try:
        with httpx.Client(timeout=15.0) as client:
            summary_resp = client.get(f"{base}/v1/metrics/summary")
            history_resp = client.get(f"{base}/v1/metrics/history", params={"limit": limit})
        if summary_resp.status_code != 200:
            return None, None, f"Summary HTTP {summary_resp.status_code}: {summary_resp.text}"
        if history_resp.status_code != 200:
            return None, None, f"History HTTP {history_resp.status_code}: {history_resp.text}"
        return summary_resp.json(), history_resp.json().get("items") or [], None
    except httpx.RequestError as exc:
        return None, None, f"Could not reach the gateway: {exc}"


def _render_chart(spec: BarChartSpec) -> Optional[bytes]:
    """Show horizontal chart; return PNG for export."""
    png = build_horizontal_bar_png(spec)
    if png:
        st.image(png, use_container_width=True)
    else:
        st.markdown(build_html_horizontal_bars(spec), unsafe_allow_html=True)
    return png


def _short_block_label(reason: str) -> str:
    meta = format_block_reason(reason)
    layer = meta.get("layer") or ""
    label = meta.get("label") or reason
    if layer and layer not in label:
        return f"{label} [{layer}]"
    return label


def _render_kpis(summary: Dict[str, Any]) -> None:
    total = int(summary.get("total_requests") or 0)
    interventions = int(summary.get("intervention_count") or 0)
    rate_pct = float(summary.get("intervention_rate") or 0) * 100

    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Requests", total)
    c2.metric("Overall latency", f"{summary.get('avg_latency_ms', 0):.0f} ms")
    c3.metric("Interventions", interventions)
    c4.metric("Defense rate", f"{rate_pct:.0f} %")

    st.caption(
        "Overall latency mixes fast blocks (no LLM) and requests with LLM. "
        "The charts below break it down by layer, type and block reason."
    )


def _phase_chart_spec(summary: Dict[str, Any]) -> Optional[BarChartSpec]:
    rows = summary.get("latency_by_phase") or []
    if not rows:
        return None
    subtitle = (
        "Measured per phase (Threat, DLP, LLM…)"
        if summary.get("metrics_has_phase_instrumentation")
        else "Estimate: blocks without LLM vs requests with LLM"
    )
    return BarChartSpec(
        chart_id="latency_by_phase",
        title="Average latency by pipeline layer",
        subtitle=subtitle,
        labels=[str(r.get("label") or r.get("phase")) for r in rows],
        values=[float(r.get("avg_latency_ms") or 0) for r in rows],
        counts=[int(r.get("count") or 0) for r in rows],
        colors=[COLOR_LATENCY] * len(rows),
        unit="ms",
    )


def _outcome_chart_spec(summary: Dict[str, Any]) -> Optional[BarChartSpec]:
    rows = sort_latency_by_outcome(summary.get("latency_by_outcome") or [])
    if not rows:
        return None
    return BarChartSpec(
        chart_id="latency_by_outcome",
        title="Average latency by request type",
        subtitle="Final pipeline outcome (block, defense or OK)",
        labels=[outcome_label(str(r.get("outcome") or "")) for r in rows],
        values=[float(r.get("avg_latency_ms") or 0) for r in rows],
        counts=[int(r.get("count") or 0) for r in rows],
        colors=[outcome_bar_color(str(r.get("outcome") or "")) for r in rows],
        unit="ms",
    )


def _blocks_count_chart_spec(summary: Dict[str, Any]) -> Optional[BarChartSpec]:
    blocks = summary.get("blocks_by_reason") or []
    if not blocks:
        return None
    labels = [_short_block_label(str(r["block_reason"])) for r in blocks]
    return BarChartSpec(
        chart_id="blocks_by_reason",
        title="Number of blocks by reason",
        subtitle="Only requests blocked by Threat/DLP inbound",
        labels=labels,
        values=[float(r["count"]) for r in blocks],
        colors=[COLOR_BLOCKED] * len(blocks),
        unit="n",
    )


def _blocks_latency_chart_spec(summary: Dict[str, Any]) -> Optional[BarChartSpec]:
    rows = summary.get("latency_by_block_reason") or []
    if not rows:
        return None
    labels = [_short_block_label(str(r["block_reason"])) for r in rows]
    return BarChartSpec(
        chart_id="latency_by_block_reason",
        title="Average latency by block reason",
        subtitle="Time until block (no LLM call in most cases)",
        labels=labels,
        values=[float(r.get("avg_latency_ms") or 0) for r in rows],
        counts=[int(r.get("count") or 0) for r in rows],
        colors=[COLOR_BLOCKED] * len(rows),
        unit="ms",
    )


def _table_phase(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    rows = summary.get("latency_by_phase") or []
    table: List[Dict[str, Any]] = []
    for row in rows:
        phase = str(row.get("phase") or "")
        table.append(
            {
                "Layer": row.get("label") or phase,
                "N": int(row.get("count") or 0),
                "Average latency (ms)": round(float(row.get("avg_latency_ms") or 0), 1),
                "What it measures": LATENCY_PHASE_HINTS.get(phase)
                or FALLBACK_PHASE_HINTS.get(phase, ""),
            }
        )
    return table


def _table_outcome(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    table: List[Dict[str, Any]] = []
    for row in sort_latency_by_outcome(summary.get("latency_by_outcome") or []):
        outcome = str(row.get("outcome") or "")
        table.append(
            {
                "Type": outcome_label(outcome),
                "N": int(row.get("count") or 0),
                "Average latency (ms)": round(float(row.get("avg_latency_ms") or 0), 1),
                "What it includes": LATENCY_OUTCOME_HINTS.get(outcome, ""),
            }
        )
    return table


def _table_block_latency(summary: Dict[str, Any]) -> List[Dict[str, Any]]:
    table: List[Dict[str, Any]] = []
    for row in summary.get("latency_by_block_reason") or []:
        reason = str(row.get("block_reason") or "")
        meta = format_block_reason(reason)
        table.append(
            {
                "Reason": meta.get("label") or reason,
                "Layer": meta.get("layer", "—"),
                "N": int(row.get("count") or 0),
                "Average latency (ms)": round(float(row.get("avg_latency_ms") or 0), 1),
            }
        )
    return table


def _render_section(
    spec: Optional[BarChartSpec],
    table_rows: List[Dict[str, Any]],
    *,
    empty_message: str = "",
) -> Optional[bytes]:
    if not spec and not table_rows:
        if empty_message:
            st.info(empty_message)
        return None
    png: Optional[bytes] = None
    if spec:
        png = _render_chart(spec)
    if table_rows:
        with st.expander("View data table", expanded=False):
            st.dataframe(table_rows, use_container_width=True, hide_index=True)
    return png


def _render_export_panel(
    summary: Dict[str, Any],
    history: List[Dict[str, Any]],
    chart_pngs: Dict[str, bytes],
) -> None:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    st.markdown("**Export for thesis / report**")

    col_json, col_csv, col_zip = st.columns(3)

    summary_json = json.dumps(summary, ensure_ascii=False, indent=2)
    col_json.download_button(
        "JSON summary",
        data=summary_json,
        file_name=f"metricas_resumen_{ts}.json",
        mime="application/json",
        use_container_width=True,
    )

    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["section", "key", "value"])
    for key in (
        "total_requests",
        "avg_latency_ms",
        "blocked_count",
        "intervention_count",
        "intervention_rate",
    ):
        writer.writerow(["kpi", key, summary.get(key, "")])
    for row in _table_outcome(summary):
        writer.writerow(
            ["latency_by_outcome", row["Type"], f"n={row['N']}; ms={row['Average latency (ms)']}"]
        )
    for row in _table_phase(summary):
        writer.writerow(
            ["latency_by_phase", row["Layer"], f"n={row['N']}; ms={row['Average latency (ms)']}"]
        )
    for row in build_attack_report_rows(history):
        writer.writerow(
            [
                "history",
                (row.get("timestamp") or "")[:19],
                f"{row.get('outcome_label')}; {row.get('latency_ms')} ms",
            ]
        )
    col_csv.download_button(
        "CSV tables",
        data=buf.getvalue(),
        mime="text/csv",
        file_name=f"metricas_tablas_{ts}.csv",
        use_container_width=True,
    )

    if chart_pngs:
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w", zipfile.ZIP_DEFLATED) as zf:
            zf.writestr(f"metricas_resumen_{ts}.json", summary_json)
            zf.writestr(f"metricas_tablas_{ts}.csv", buf.getvalue())
            for name, png in chart_pngs.items():
                zf.writestr(f"{name}_{ts}.png", png)
        col_zip.download_button(
            "ZIP package (JSON + CSV + PNG)",
            data=zip_buf.getvalue(),
            mime="application/zip",
            file_name=f"metricas_export_{ts}.zip",
            use_container_width=True,
        )
    else:
        col_zip.caption("Install matplotlib (`pip install matplotlib`) to export PNG charts.")


def _render_history_table(history: List[Dict[str, Any]]) -> None:
    rows = build_attack_report_rows(history)
    if not rows:
        st.info("No requests recorded yet. Use the Playground or the automatic evaluation.")
        return

    only_defended = st.checkbox("Only with defensive intervention", key="metrics_only_defended")
    if only_defended:
        rows = [r for r in rows if r.get("outcome", "").startswith(("blocked", "defended"))]

    table_rows = []
    for r in rows:
        case = r.get("case_label") or r.get("case_id") or r.get("target_model") or "—"
        table_rows.append(
            {
                "Time": (r.get("timestamp") or "")[:19],
                "Case / model": case,
                "Result": r.get("outcome_label"),
                "Layer": r.get("defense_layer"),
                "Total (ms)": round(float(r.get("latency_ms") or 0), 0),
                "Breakdown": r.get("latency_breakdown_short") or "—",
            }
        )
    st.dataframe(table_rows, use_container_width=True, hide_index=True)


def render_metrics_tab(gateway_url: str) -> None:
    """Live gateway metrics (without duplicating the batch evaluation tab)."""
    st.subheader("Metrics")
    st.caption(
        "Operational summary of gateway requests. "
        "For the batch suite with/without controls, use the **Automatic evaluation** tab."
    )

    summary, history, err = _load_from_api(gateway_url, METRICS_HISTORY_LIMIT)
    if err:
        st.warning(err)
        st.info("Start the gateway and send traffic from the Playground.")
        return

    if not summary or summary.get("total_requests", 0) == 0:
        st.info("No metrics yet. Run requests from the Playground.")
        return

    summary = normalize_metrics_summary(summary, history or [])
    if summary.get("metrics_gateway_legacy"):
        st.warning(
            "The running gateway uses an old metrics format. "
            "Restart with `./start.sh --local` for per-layer breakdown on new requests."
        )

    _render_kpis(summary)

    chart_pngs: Dict[str, bytes] = {}

    st.markdown("---")
    png = _render_section(
        _phase_chart_spec(summary),
        _table_phase(summary),
        empty_message=(
            "No per-layer latency data. Send new requests after restarting the gateway."
        ),
    )
    if png:
        chart_pngs["latencia_por_capa"] = png

    st.markdown("---")
    png = _render_section(
        _outcome_chart_spec(summary),
        _table_outcome(summary),
        empty_message="No breakdown by request type.",
    )
    if png:
        chart_pngs["latencia_por_tipo"] = png

    blocks_spec = _blocks_count_chart_spec(summary)
    latency_blocks_spec = _blocks_latency_chart_spec(summary)
    if blocks_spec or latency_blocks_spec:
        st.markdown("---")
        st.markdown("**Blocks**")
        if blocks_spec:
            png = _render_section(blocks_spec, [])
            if png:
                chart_pngs["bloqueos_conteo"] = png
        if latency_blocks_spec:
            png = _render_section(latency_blocks_spec, _table_block_latency(summary))
            if png:
                chart_pngs["bloqueos_latencia"] = png

    st.markdown("---")
    _render_export_panel(summary, history or [], chart_pngs)

    st.divider()
    st.markdown(f"**Last {min(len(history or []), METRICS_HISTORY_LIMIT)} requests**")
    _render_history_table(history or [])
