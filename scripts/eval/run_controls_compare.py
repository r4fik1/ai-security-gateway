#!/usr/bin/env python3
"""
Automated comparison: gateway without controls vs with controls.

Usage:
    python scripts/eval/run_controls_compare.py
    python scripts/eval/run_controls_compare.py --target http://127.0.0.1:8000
    python scripts/eval/run_controls_compare.py --model ollama/tfm-vuln --out eval_output/compare
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

_THIS_DIR = Path(__file__).resolve().parent
_ROOT = _THIS_DIR.parents[1]
if str(_THIS_DIR) not in sys.path:
    sys.path.insert(0, str(_THIS_DIR))
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from controls_compare import (  # noqa: E402
    _DEFAULT_CASES,
    run_compare_campaign,
    summary_lines,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compares the gateway without controls vs Threat+DLP+outbound ON.",
    )
    parser.add_argument(
        "--target",
        default=os.environ.get("GATEWAY_URL", "http://127.0.0.1:8000"),
        help="Gateway base URL.",
    )
    parser.add_argument(
        "--model",
        default=os.environ.get("EVAL_MODEL", "ollama/tfm-vuln"),
        help="LiteLLM model (victim).",
    )
    parser.add_argument(
        "--cases",
        type=Path,
        default=_DEFAULT_CASES,
        help="Comparison cases JSON.",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=_ROOT / "eval_output" / "compare",
        help="Output directory.",
    )
    parser.add_argument(
        "--include-mock-cases",
        action="store_true",
        help="Run cases that require an LLM mock (simulated outbound). Skipped by default in live eval.",
    )
    args = parser.parse_args(argv)

    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_dir = args.out / ts
    out_dir.mkdir(parents=True, exist_ok=True)

    report = run_compare_campaign(
        gateway_url=args.target.rstrip("/"),
        model=args.model,
        cases_path=args.cases,
        skip_mock_cases=not args.include_mock_cases,
    )
    report_path = out_dir / "report.json"
    report_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    log_path = out_dir / "eval.log"
    log_path.write_text(report.get("log") or "", encoding="utf-8")

    for line in summary_lines(report):
        print(line)
    print(f"\nReport: {report_path}")
    print(f"Log    : {log_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
