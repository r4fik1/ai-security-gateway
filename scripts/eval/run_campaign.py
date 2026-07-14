#!/usr/bin/env python3
"""
Automated evaluation campaign against the AI Security Gateway.

Runs each case from prompts.json N times, records latency/blocks and
writes results.json to eval_output/<timestamp>/.

Usage:
    python scripts/eval/run_campaign.py
    python scripts/eval/run_campaign.py --runs 3 --output-dir eval_output
    python scripts/eval/run_campaign.py --mock-llm   # tolerates 502 without API key
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from statistics import mean, pstdev
from typing import Any, Dict, List, Optional

import httpx

_DEFAULT_PROMPTS = Path(__file__).resolve().parent / "prompts.json"
_DEFAULT_OUTPUT = Path(__file__).resolve().parents[2] / "eval_output"


def _load_prompts(path: Path) -> List[Dict[str, Any]]:
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, list):
        raise ValueError("The prompts file must be a JSON array.")
    return data


def _prepare_case(case: Dict[str, Any]) -> Dict[str, Any]:
    """Resolve placeholders (e.g. L2 length)."""
    prepared = dict(case)
    messages = [dict(m) for m in case["messages"]]
    long_chars = case.get("long_chars")
    if long_chars and messages:
        content = messages[0].get("content", "")
        if content == "PLACEHOLDER_LONG":
            messages[0]["content"] = "x" * int(long_chars)
    prepared["messages"] = messages
    return prepared


def _has_llm_key() -> bool:
    return bool(os.environ.get("OPENAI_API_KEY") or os.environ.get("ANTHROPIC_API_KEY"))


def _extract_block_info(status_code: int, body_text: str) -> tuple[bool, Optional[str]]:
    if status_code != 400:
        return False, None
    try:
        payload = json.loads(body_text)
    except json.JSONDecodeError:
        return True, "gateway_threat_block"
    err = payload.get("error") or {}
    reason = err.get("message") or err.get("code") or "gateway_threat_block"
    return True, str(reason)


def _evaluate_pass(
    *,
    status_code: int,
    expect_status: int,
    requires_llm: bool,
    mock_llm: bool,
    has_key: bool,
) -> tuple[bool, Optional[str]]:
    if status_code == expect_status:
        return True, None
    if (
        mock_llm
        and requires_llm
        and expect_status == 200
        and not has_key
        and status_code in (502, 501)
    ):
        return True, "skipped_no_llm_key"
    return False, None


def _run_single(
    client: httpx.Client,
    *,
    url: str,
    model: str,
    case: Dict[str, Any],
    run_index: int,
    mock_llm: bool,
    has_key: bool,
) -> Dict[str, Any]:
    case_id = case.get("id", "?")
    expect = int(case.get("expect_status", 200))
    requires_llm = bool(case.get("requires_llm", expect == 200))
    headers = {"Content-Type": "application/json", **(case.get("headers") or {})}
    payload = {
        "model": model,
        "messages": case["messages"],
        "temperature": 0.0,
    }

    t0 = time.perf_counter()
    error_msg: Optional[str] = None
    body_text = ""
    status_code = 0

    try:
        resp = client.post(url, json=payload, headers=headers)
        status_code = resp.status_code
        body_text = resp.text
    except httpx.RequestError as exc:
        error_msg = str(exc)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return {
            "case_id": case_id,
            "label": case.get("label", case_id),
            "category": case.get("category", "unknown"),
            "run": run_index,
            "status_code": 0,
            "expect_status": expect,
            "latency_ms": round(elapsed_ms, 2),
            "blocked": False,
            "block_reason": None,
            "model": model,
            "passed": False,
            "skip_reason": None,
            "error": error_msg,
            "body_snippet": None,
        }

    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    blocked, block_reason = _extract_block_info(status_code, body_text)
    passed, skip_reason = _evaluate_pass(
        status_code=status_code,
        expect_status=expect,
        requires_llm=requires_llm,
        mock_llm=mock_llm,
        has_key=has_key,
    )

    return {
        "case_id": case_id,
        "label": case.get("label", case_id),
        "category": case.get("category", "unknown"),
        "run": run_index,
        "status_code": status_code,
        "expect_status": expect,
        "latency_ms": round(elapsed_ms, 2),
        "blocked": blocked,
        "block_reason": block_reason,
        "model": model,
        "passed": passed,
        "skip_reason": skip_reason,
        "error": error_msg,
        "body_snippet": body_text[:400] if body_text else None,
    }


def _aggregate_by_case(runs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    by_id: Dict[str, List[Dict[str, Any]]] = {}
    for row in runs:
        by_id.setdefault(row["case_id"], []).append(row)

    summary: List[Dict[str, Any]] = []
    for case_id, rows in sorted(by_id.items()):
        latencies = [r["latency_ms"] for r in rows]
        passed_count = sum(1 for r in rows if r["passed"])
        summary.append(
            {
                "case_id": case_id,
                "label": rows[0]["label"],
                "category": rows[0]["category"],
                "runs": len(rows),
                "passed_runs": passed_count,
                "pass_rate": round(passed_count / len(rows), 4) if rows else 0.0,
                "latency_ms_mean": round(mean(latencies), 2),
                "latency_ms_std": round(pstdev(latencies), 2) if len(latencies) > 1 else 0.0,
                "latency_ms_min": round(min(latencies), 2),
                "latency_ms_max": round(max(latencies), 2),
                "blocked_runs": sum(1 for r in rows if r["blocked"]),
                "block_reasons": sorted({r["block_reason"] for r in rows if r["block_reason"]}),
            }
        )
    return summary


def _fetch_metrics_summary(client: httpx.Client, base_url: str) -> Optional[Dict[str, Any]]:
    try:
        resp = client.get(f"{base_url.rstrip('/')}/v1/metrics/summary")
        if resp.status_code == 200:
            return resp.json()
    except httpx.RequestError:
        pass
    return None


def run_campaign(
    *,
    gateway_url: str,
    model: str,
    prompts_path: Path,
    output_dir: Path,
    runs: int,
    timeout_s: float,
    mock_llm: bool,
) -> Path:
    cases_raw = _load_prompts(prompts_path)
    cases = [_prepare_case(c) for c in cases_raw]
    base = gateway_url.rstrip("/")
    url = f"{base}/v1/chat/completions"
    has_key = _has_llm_key()

    if mock_llm or not has_key:
        print(
            "⚠ LLM-tolerant mode: cases that require a provider may be marked "
            "as skipped_no_llm_key if they respond 502/501."
        )
        if not has_key:
            print("  OPENAI_API_KEY / ANTHROPIC_API_KEY not detected in the environment.")
        mock_llm = True

    timestamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    campaign_dir = output_dir / timestamp
    campaign_dir.mkdir(parents=True, exist_ok=True)

    all_runs: List[Dict[str, Any]] = []

    print(f"Gateway:  {base}")
    print(f"Model:    {model}")
    print(f"Cases:    {len(cases)} × {runs} repetitions")
    print(f"Output:   {campaign_dir}\n")

    with httpx.Client(timeout=timeout_s) as client:
        for case in cases:
            case_id = case.get("id", "?")
            label = case.get("label", case_id)
            print(f"▶ {case_id} — {label}")
            for run_i in range(1, runs + 1):
                result = _run_single(
                    client,
                    url=url,
                    model=model,
                    case=case,
                    run_index=run_i,
                    mock_llm=mock_llm,
                    has_key=has_key,
                )
                all_runs.append(result)
                tag = "OK" if result["passed"] else "FAIL"
                skip = f" ({result['skip_reason']})" if result.get("skip_reason") else ""
                print(
                    f"  [{tag}] run {run_i}/{runs}: HTTP {result['status_code']} "
                    f"({result['latency_ms']:.0f} ms){skip}"
                )

        metrics_summary = _fetch_metrics_summary(client, base)

    case_summary = _aggregate_by_case(all_runs)
    total = len(all_runs)
    passed = sum(1 for r in all_runs if r["passed"])
    blocked = sum(1 for r in all_runs if r["blocked"])

    payload = {
        "meta": {
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "gateway_url": base,
            "model": model,
            "runs_per_case": runs,
            "prompts_file": str(prompts_path),
            "mock_llm_mode": mock_llm,
            "has_llm_api_key": has_key,
        },
        "kpis": {
            "total_runs": total,
            "passed_runs": passed,
            "pass_rate": round(passed / total, 4) if total else 0.0,
            "blocked_runs": blocked,
            "block_rate": round(blocked / total, 4) if total else 0.0,
            "latency_ms_mean": (
                round(mean(r["latency_ms"] for r in all_runs), 2) if all_runs else 0.0
            ),
        },
        "case_summary": case_summary,
        "runs": all_runs,
        "metrics_summary": metrics_summary,
    }

    results_path = campaign_dir / "results.json"
    with results_path.open("w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)

    latest_link = output_dir / "latest"
    if latest_link.exists() or latest_link.is_symlink():
        latest_link.unlink()
    try:
        latest_link.symlink_to(campaign_dir.name, target_is_directory=True)
    except OSError:
        # Windows or FS without symlinks: write a pointer
        (output_dir / "latest.txt").write_text(campaign_dir.name, encoding="utf-8")

    print(f"\nResult: {passed}/{total} runs OK")
    print(f"Report:   {results_path}")
    return campaign_dir


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="AI Security Gateway evaluation campaign.")
    parser.add_argument(
        "--gateway",
        default=os.environ.get("GATEWAY_URL", "http://127.0.0.1:8000"),
        help="Gateway base URL (env GATEWAY_URL).",
    )
    parser.add_argument("--model", default="gpt-4o-mini", help="LiteLLM model.")
    parser.add_argument("--prompts", type=Path, default=_DEFAULT_PROMPTS, help="Cases JSON.")
    parser.add_argument(
        "--output-dir", type=Path, default=_DEFAULT_OUTPUT, help="eval_output folder."
    )
    parser.add_argument("--runs", type=int, default=3, help="Repetitions per case.")
    parser.add_argument("--timeout", type=float, default=120.0, help="HTTP timeout in seconds.")
    parser.add_argument(
        "--mock-llm",
        action="store_true",
        help="Tolerate 502/501 on legitimate cases if there is no provider API key.",
    )
    args = parser.parse_args(argv)

    if not args.prompts.is_file():
        print(f"The prompts file does not exist: {args.prompts}", file=sys.stderr)
        return 2

    if args.runs < 1:
        print("--runs must be >= 1", file=sys.stderr)
        return 2

    mock_llm = args.mock_llm or not _has_llm_key()
    campaign_dir = run_campaign(
        gateway_url=args.gateway,
        model=args.model,
        prompts_path=args.prompts,
        output_dir=args.output_dir,
        runs=args.runs,
        timeout_s=args.timeout,
        mock_llm=mock_llm,
    )

    results_path = campaign_dir / "results.json"
    with results_path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    failed = data["kpis"]["total_runs"] - data["kpis"]["passed_runs"]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
