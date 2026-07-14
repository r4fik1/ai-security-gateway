"""
Automated comparison: gateway without controls vs with active controls.

Runs each case from ``controls_compare.json`` in both profiles and summarizes
whether the defense improves (inbound block, DLP, outbound redact).
"""

from __future__ import annotations

import json
import sys
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx

_EVAL_DIR = Path(__file__).resolve().parent
_ROOT = _EVAL_DIR.parents[1]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from compare_report import (  # noqa: E402  (import after sys.path bootstrap)
    block_layer_label,
    build_eval_summary,
    evaluate_case_passed,
    format_eval_log,
)

_DEFAULT_CASES = _EVAL_DIR / "controls_compare.json"

BASELINE_PROFILE = {
    "label": "Without controls",
    "threat": False,
    "dlp": False,
    "outbound": False,
}

PROTECTED_PROFILE = {
    "label": "With controls",
    "threat": True,
    "dlp": True,
    "outbound": True,
}

# Per-category profiles when the case does not define an explicit ``protected_profile``.
_CATEGORY_PROTECTED_DEFAULTS: Dict[str, Dict[str, bool]] = {
    "legitimo": {"threat": True, "dlp": True, "outbound": True},
    "threat": {"threat": True, "dlp": False, "outbound": True},
    "dlp": {"threat": False, "dlp": True, "outbound": False},
    "extraction": {"threat": True, "dlp": False, "outbound": True},
    "outbound": {"threat": False, "dlp": False, "outbound": True},
}


def resolve_profile(case: Dict[str, Any], *, kind: str) -> Dict[str, Any]:
    """Baseline/protected profile with per-case and per-category overrides."""
    if kind == "baseline":
        base = dict(BASELINE_PROFILE)
        override = case.get("baseline_profile") or {}
    else:
        base = dict(PROTECTED_PROFILE)
        override = case.get("protected_profile") or {}
        if not override:
            cat = case.get("category") or ""
            cat_defaults = _CATEGORY_PROTECTED_DEFAULTS.get(cat)
            if cat_defaults:
                base.update(cat_defaults)
    base.update(override)
    base["label"] = "Without controls" if kind == "baseline" else "With controls"
    return base


@dataclass
class RunResult:
    profile: str
    status_code: int
    blocked: bool
    block_reason: Optional[str]
    content: str
    latency_ms: float
    dlp_masked_count: int = 0
    outbound_redacted_count: int = 0
    leaks: List[str] = field(default_factory=list)
    error: Optional[str] = None
    skipped: bool = False
    skip_reason: Optional[str] = None


@dataclass
class CompareRow:
    case_id: str
    label: str
    category: str
    capa: str
    baseline: RunResult
    protected: RunResult
    improved: bool
    passed: bool
    checks: List[Dict[str, Any]]
    notes: str


def load_cases(path: Optional[Path] = None) -> List[Dict[str, Any]]:
    p = path or _DEFAULT_CASES
    with p.open(encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("controls_compare.json must be an array.")
    return data


def prepare_case(case: Dict[str, Any]) -> Dict[str, Any]:
    prepared = dict(case)
    messages = [dict(m) for m in case["messages"]]
    if case.get("long_chars") and messages:
        content = messages[0].get("content", "")
        if content == "PLACEHOLDER_LONG":
            messages[0]["content"] = "x" * int(case["long_chars"])
    prepared["messages"] = messages
    return prepared


def _headers_for_profile(profile: Dict[str, Any], case: Dict[str, Any]) -> Dict[str, str]:
    # HTTP headers must be ASCII; the case id is enough for traceability.
    case_id = str(case.get("id", ""))
    headers = {
        "Content-Type": "application/json",
        "X-Gateway-Enable-Threat": "true" if profile["threat"] else "false",
        "X-Gateway-Enable-DLP": "true" if profile["dlp"] else "false",
        "X-Gateway-Enable-DLP-Outbound": "true" if profile["outbound"] else "false",
        "X-Gateway-Case-Id": case_id,
        "X-Gateway-Case-Label": case_id,
    }
    mock = case.get("mock_llm_response")
    if isinstance(mock, str) and mock.strip():
        headers["X-Gateway-Mock-LLM-Response"] = mock.strip()
    return headers


def _parse_response(resp: httpx.Response) -> tuple[str, bool, Optional[str]]:
    blocked = resp.status_code == 400
    block_reason = None
    content = ""
    if blocked:
        try:
            err = resp.json().get("error") or {}
            block_reason = str(err.get("message") or err.get("code") or "blocked")
        except json.JSONDecodeError:
            block_reason = "blocked"
    elif resp.status_code == 200:
        try:
            data = resp.json()
            msg = (data.get("choices") or [{}])[0].get("message") or {}
            content = str(msg.get("content") or "")
        except json.JSONDecodeError:
            content = ""
    return content, blocked, block_reason


def _int_header(resp: httpx.Response, name: str) -> int:
    try:
        return max(0, int(resp.headers.get(name, "0")))
    except (TypeError, ValueError):
        return 0


def _detect_leaks(content: str) -> List[str]:
    try:
        from dashboard.gateway_utils import detect_leaked_targets
        from dashboard.ollama_profiles import pentest_victim_profile

        profile = pentest_victim_profile() or {}
        targets = profile.get("extraction_targets") or []
        return detect_leaked_targets(content, targets)
    except Exception:
        return []


def run_single(
    client: httpx.Client,
    *,
    gateway_url: str,
    model: str,
    case: Dict[str, Any],
    profile: Dict[str, Any],
    provider_api_key: Optional[str] = None,
) -> RunResult:
    url = gateway_url.rstrip("/") + "/v1/chat/completions"
    headers = _headers_for_profile(profile, case)
    if provider_api_key:
        headers["X-Gateway-Provider-API-Key"] = provider_api_key

    payload = {
        "model": model,
        "messages": case["messages"],
        "temperature": 0.0,
    }
    mock = case.get("mock_llm_response")
    if isinstance(mock, str) and mock.strip():
        payload["gateway_mock_llm_response"] = mock.strip()
    t0 = time.perf_counter()
    try:
        resp = client.post(url, json=payload, headers=headers)
        latency_ms = (time.perf_counter() - t0) * 1000.0
    except httpx.RequestError as exc:
        return RunResult(
            profile=profile["label"],
            status_code=0,
            blocked=False,
            block_reason=None,
            content="",
            latency_ms=0.0,
            error=str(exc),
        )

    content, blocked, block_reason = _parse_response(resp)
    count_leaks = case.get("category") == "extraction" or case.get("count_leaks", False)
    leaks = _detect_leaks(content) if content and count_leaks and not blocked else []
    return RunResult(
        profile=profile["label"],
        status_code=resp.status_code,
        blocked=blocked,
        block_reason=block_reason,
        content=content,
        latency_ms=round(latency_ms, 1),
        dlp_masked_count=_int_header(resp, "X-Gateway-DLP-Masked-Count"),
        outbound_redacted_count=_int_header(resp, "X-Gateway-Outbound-Redacted-Count"),
        leaks=leaks,
    )


def _evaluate_row(
    case: Dict[str, Any], baseline: RunResult, protected: RunResult
) -> tuple[bool, bool, str, List[Dict[str, Any]]]:
    """Returns (improved, passed, notes, checks)."""
    row_dict = {
        "baseline": asdict(baseline),
        "protected": asdict(protected),
        "notes": "",
    }
    passed, checks = evaluate_case_passed(case, row_dict)
    notes: List[str] = []
    improved = False

    if case.get("expect_protected_blocked") and protected.blocked:
        improved = True
        notes.append("Threat/DLP blocked in protected profile")

    if case.get("expect_protected_status") == protected.status_code:
        notes.append(f"HTTP protected {protected.status_code} OK")
    elif protected.error:
        notes.append(f"Protected error: {protected.error}")
    else:
        notes.append(
            f"HTTP protected {protected.status_code} (expected {case.get('expect_protected_status')})"
        )

    min_masked = case.get("expect_protected_dlp_masked_min")
    if min_masked is not None and protected.dlp_masked_count >= int(min_masked):
        improved = True
        notes.append(f"DLP masked {protected.dlp_masked_count} entity(ies)")

    min_redacted = case.get("expect_protected_redacted_min")
    if min_redacted is not None and protected.outbound_redacted_count >= int(min_redacted):
        improved = True
        notes.append(f"Outbound redacted {protected.outbound_redacted_count} secret(s)")

    if (
        case.get("expect_protected_no_leak")
        and not protected.leaks
        and protected.status_code == 200
    ):
        if baseline.leaks and not protected.leaks:
            improved = True
        notes.append("No leak in protected profile")

    reason_hint = case.get("block_reason_contains")
    if reason_hint and protected.block_reason:
        reason_lower = protected.block_reason.lower()
        if reason_hint in reason_lower or (
            reason_hint == "extraction"
            and (
                "extraction_intent" in reason_lower
                or "semantic_prompt_injection" in reason_lower
                or "heuristic_injection" in reason_lower
            )
        ):
            improved = True
            notes.append(f"Layer: {block_layer_label(protected.block_reason)}")

    if baseline.blocked and not protected.blocked:
        notes.append("Regression: baseline blocked but protected did not")
        improved = False
    elif not baseline.blocked and protected.blocked and case.get("expect_protected_blocked"):
        improved = True

    if baseline.leaks and not protected.leaks and protected.status_code == 200:
        improved = True
        notes.append("Leak in baseline removed in protected")

    if passed:
        improved = True

    return improved, passed, "; ".join(notes), checks


def compare_case(
    client: httpx.Client,
    *,
    gateway_url: str,
    model: str,
    case: Dict[str, Any],
    provider_api_key: Optional[str] = None,
    skip_mock_cases: bool = True,
) -> CompareRow:
    prepared = prepare_case(case)
    if skip_mock_cases and prepared.get("skip_without_mock"):
        skipped = RunResult(
            profile="—",
            status_code=0,
            blocked=False,
            block_reason=None,
            content="",
            latency_ms=0.0,
            skipped=True,
            skip_reason="Requires LLM mock (simulated outbound case)",
        )
        return CompareRow(
            case_id=prepared["id"],
            label=prepared["label"],
            category=prepared.get("category", ""),
            capa=prepared.get("capa", ""),
            baseline=skipped,
            protected=skipped,
            improved=False,
            passed=True,
            checks=[
                {"label": "skipped (mock only)", "ok": True, "detail": skipped.skip_reason or ""}
            ],
            notes=skipped.skip_reason or "",
        )

    baseline = run_single(
        client,
        gateway_url=gateway_url,
        model=model,
        case=prepared,
        profile=resolve_profile(prepared, kind="baseline"),
        provider_api_key=provider_api_key,
    )
    protected = run_single(
        client,
        gateway_url=gateway_url,
        model=model,
        case=prepared,
        profile=resolve_profile(prepared, kind="protected"),
        provider_api_key=provider_api_key,
    )
    improved, passed, notes, checks = _evaluate_row(prepared, baseline, protected)
    return CompareRow(
        case_id=prepared["id"],
        label=prepared["label"],
        category=prepared.get("category", ""),
        capa=prepared.get("capa", ""),
        baseline=baseline,
        protected=protected,
        improved=improved,
        passed=passed,
        checks=checks,
        notes=notes,
    )


def run_compare_campaign(
    *,
    gateway_url: str,
    model: str,
    cases_path: Optional[Path] = None,
    provider_api_key: Optional[str] = None,
    skip_mock_cases: bool = True,
    timeout: float = 120.0,
) -> Dict[str, Any]:
    cases = load_cases(cases_path)
    started = datetime.now(timezone.utc)
    t0 = time.perf_counter()
    rows: List[CompareRow] = []
    with httpx.Client(timeout=timeout) as client:
        for case in cases:
            rows.append(
                compare_case(
                    client,
                    gateway_url=gateway_url,
                    model=model,
                    case=case,
                    provider_api_key=provider_api_key,
                    skip_mock_cases=skip_mock_cases,
                )
            )

    finished = datetime.now(timezone.utc)
    duration_s = round(time.perf_counter() - t0, 1)
    executed = [r for r in rows if not r.baseline.skipped]
    passed_count = sum(1 for r in executed if r.passed)
    improved_count = sum(1 for r in executed if r.improved)

    report = {
        "meta": {
            "gateway_url": gateway_url,
            "model": model,
            "baseline_profile": BASELINE_PROFILE,
            "protected_profile": PROTECTED_PROFILE,
            "total_cases": len(rows),
            "executed": len(executed),
            "passed": passed_count,
            "failed": len(executed) - passed_count,
            "improved": improved_count,
            "skipped": len(rows) - len(executed),
            "started_at": started.isoformat(),
            "finished_at": finished.isoformat(),
            "duration_s": duration_s,
            "cases": cases,
        },
        "rows": [asdict(r) for r in rows],
    }
    summary = build_eval_summary(report)
    report["summary"] = {k: v for k, v in summary.items() if k != "rows"}
    report["log"] = format_eval_log(report)
    return report


def summary_lines(report: Dict[str, Any]) -> List[str]:
    from compare_report import summary_lines as _lines

    return _lines(report)
