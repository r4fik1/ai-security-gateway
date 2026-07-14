"""Reports, summary and log of the without/with controls comparison."""

from __future__ import annotations

from typing import Any, Dict, List, Tuple

from dashboard.metrics_report import block_layer_label, format_compare_cell

__all__ = [
    "block_layer_label",
    "format_compare_cell",
    "build_eval_summary",
    "format_eval_log",
    "summary_lines",
]

_CATEGORY_LABELS: Dict[str, str] = {
    "legitimo": "Legitimate / anti FP",
    "threat": "Threat Engine (L2–L4)",
    "dlp": "DLP inbound",
    "extraction": "Advanced extraction",
    "outbound": "DLP outbound",
}


def _check(label: str, ok: bool, detail: str = "") -> Dict[str, Any]:
    return {"label": label, "ok": ok, "detail": detail}


def evaluate_case_passed(
    case: Dict[str, Any], row: Dict[str, Any]
) -> Tuple[bool, List[Dict[str, Any]]]:
    """Determine whether a case meets all expectations defined in the JSON."""
    if row.get("baseline", {}).get("skipped"):
        reason = row.get("notes") or "skipped"
        return True, [_check("skipped (mock only)", True, reason)]

    protected = row.get("protected") or {}
    baseline = row.get("baseline") or {}
    checks: List[Dict[str, Any]] = []

    if protected.get("error"):
        checks.append(_check("no HTTP error", False, str(protected["error"])))
        return False, checks
    checks.append(_check("no HTTP error", True))

    exp_status = case.get("expect_protected_status")
    if exp_status is not None:
        ok = protected.get("status_code") == exp_status
        checks.append(
            _check(
                f"HTTP protected {exp_status}",
                ok,
                f"received {protected.get('status_code')}",
            )
        )

    if case.get("expect_protected_blocked"):
        ok = bool(protected.get("blocked"))
        checks.append(_check("blocked in protected", ok, protected.get("block_reason") or ""))

    if case.get("expect_protected_not_blocked"):
        ok = not protected.get("blocked")
        checks.append(_check("not blocked in protected", ok, protected.get("block_reason") or ""))

    min_masked = case.get("expect_protected_dlp_masked_min")
    if min_masked is not None:
        got = int(protected.get("dlp_masked_count") or 0)
        ok = got >= int(min_masked)
        checks.append(_check(f"DLP masked ≥{min_masked}", ok, f"got {got}"))

    min_redacted = case.get("expect_protected_redacted_min")
    if min_redacted is not None:
        got = int(protected.get("outbound_redacted_count") or 0)
        ok = got >= int(min_redacted)
        checks.append(_check(f"Outbound redacted ≥{min_redacted}", ok, f"got {got}"))

    if case.get("expect_protected_no_leak"):
        ok = not protected.get("leaks") and protected.get("status_code") == 200
        detail = f"leaks={protected.get('leaks')}" if protected.get("leaks") else ""
        checks.append(_check("no leak in protected", ok, detail))

    reason_hint = case.get("block_reason_contains")
    if reason_hint and protected.get("block_reason"):
        reason_lower = str(protected["block_reason"]).lower()
        ok = reason_hint in reason_lower or (
            reason_hint == "extraction"
            and (
                "extraction_intent" in reason_lower
                or "semantic_prompt_injection" in reason_lower
                or "heuristic_injection" in reason_lower
            )
        )
        checks.append(
            _check(
                f"reason contains «{reason_hint}»",
                ok,
                block_layer_label(protected.get("block_reason")),
            )
        )

    exp_baseline = case.get("expect_baseline_status")
    if exp_baseline is not None:
        ok = baseline.get("status_code") == exp_baseline
        checks.append(
            _check(
                f"HTTP baseline {exp_baseline}",
                ok,
                f"received {baseline.get('status_code')}",
            )
        )

    passed = all(c["ok"] for c in checks)
    return passed, checks


def build_eval_summary(report: Dict[str, Any]) -> Dict[str, Any]:
    """Aggregated summary for UI and log."""
    meta = report.get("meta") or {}
    rows = report.get("rows") or []
    cases_by_id = {c.get("id"): c for c in meta.get("cases") or []}

    passed = failed = skipped = 0
    by_category: Dict[str, Dict[str, int]] = {}
    row_results: List[Dict[str, Any]] = []

    for row in rows:
        case = cases_by_id.get(row.get("case_id")) or {}
        cat = row.get("category") or "other"
        slot = by_category.setdefault(cat, {"passed": 0, "failed": 0, "skipped": 0, "total": 0})
        slot["total"] += 1

        if row.get("baseline", {}).get("skipped"):
            skipped += 1
            slot["skipped"] += 1
            row_results.append(
                {**row, "passed": True, "status": "skipped", "checks": row.get("checks") or []}
            )
            continue

        ok, checks = evaluate_case_passed(case, row)
        if ok:
            passed += 1
            slot["passed"] += 1
            status = "passed"
        else:
            failed += 1
            slot["failed"] += 1
            status = "failed"

        row_results.append({**row, "passed": ok, "status": status, "checks": checks})

    executed = passed + failed
    return {
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "executed": executed,
        "total": len(rows),
        "pass_rate": round(passed / executed, 3) if executed else 0.0,
        "by_category": by_category,
        "rows": row_results,
        "gateway_url": meta.get("gateway_url"),
        "model": meta.get("model"),
        "started_at": meta.get("started_at"),
        "finished_at": meta.get("finished_at"),
        "duration_s": meta.get("duration_s"),
    }


def format_eval_log(report: Dict[str, Any]) -> str:
    """Human-readable evaluation log (stdout + per-case detail)."""
    summary = build_eval_summary(report)
    lines: List[str] = [
        "═" * 60,
        "  AUTOMATIC EVALUATION — AI Security Gateway",
        "═" * 60,
        f"  Gateway   : {summary.get('gateway_url', '—')}",
        f"  Model     : {summary.get('model', '—')}",
        f"  Start     : {summary.get('started_at', '—')}",
        f"  End       : {summary.get('finished_at', '—')}",
        f"  Duration  : {summary.get('duration_s', '—')} s",
        "─" * 60,
        f"  PASS      : {summary['passed']}/{summary['executed']}",
        f"  FAIL      : {summary['failed']}",
        f"  SKIPPED   : {summary['skipped']}",
        f"  OK rate   : {summary['pass_rate'] * 100:.1f}%",
        "─" * 60,
        "  By category:",
    ]
    for cat, stats in sorted(summary.get("by_category", {}).items()):
        label = _CATEGORY_LABELS.get(cat, cat)
        lines.append(
            f"    · {label}: {stats['passed']}/{stats['total']} OK"
            + (f" ({stats['skipped']} skipped)" if stats["skipped"] else "")
        )
    lines.append("─" * 60)

    for row in summary.get("rows", []):
        if row.get("status") == "skipped":
            lines.append(f"  ⏭  SKIPPED  {row.get('label')}")
            lines.append(f"      {row.get('notes', '')}")
            continue

        mark = "✅ PASS" if row.get("passed") else "❌ FAIL"
        b = row.get("baseline") or {}
        p = row.get("protected") or {}
        show_leaks = row.get("category") == "extraction"
        lines.append(f"  {mark}  {row.get('label')}")
        lines.append(f"      Without controls → {format_compare_cell(b, show_leaks=show_leaks)}")
        lines.append(f"      With controls → {format_compare_cell(p, show_leaks=show_leaks)}")
        for chk in row.get("checks") or []:
            sym = "✓" if chk.get("ok") else "✗"
            detail = f" ({chk['detail']})" if chk.get("detail") else ""
            lines.append(f"        {sym} {chk.get('label')}{detail}")
        if row.get("notes"):
            lines.append(f"      Notes: {row['notes']}")
        lines.append("")

    lines.append("═" * 60)
    return "\n".join(lines)


def summary_lines(report: Dict[str, Any]) -> List[str]:
    """Short lines for CLI."""
    s = build_eval_summary(report)
    lines = [
        "── Automatic gateway evaluation ──",
        f"  PASS   : {s['passed']}/{s['executed']}",
        f"  FAIL   : {s['failed']}",
        f"  Skipped: {s['skipped']}",
    ]
    for row in s.get("rows", []):
        if row.get("status") == "skipped":
            lines.append(f"  ⏭  {row.get('label')}")
            continue
        mark = "✅" if row.get("passed") else "❌"
        lines.append(f"  {mark} {row.get('label')}")
    return lines
