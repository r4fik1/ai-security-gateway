#!/usr/bin/env python3
"""
DLP demo before/after (no API key) — captures for the thesis.

For each prompt with PII it shows the three views of the privacy pipeline:

  1. What the user WRITES (original text).
  2. What the LLM provider WOULD RECEIVE:
        - BEFORE (DLP off): PII in clear  → data leak.
        - AFTER (DLP on): PII masked with <TYPE_n> tokens (+ token_map).
  3. What the user RECEIVES back after deanonymize (PII restored).

It does not call any LLM: it uses the real DLP engine (app.security.dlp_engine)
and simulates the assistant response by reusing the tokens, so it works without a key.

Usage:
    python scripts/eval/demo_dlp.py
    python scripts/eval/demo_dlp.py --prompt "Email: ana@test.com, IBAN ES12 3456 7890 1234 5678 9012"
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List

_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(_ROOT))

from app.security.dlp_engine import (  # noqa: E402
    apply_dlp_inbound,
    deanonymize_assistant_content,
)

_DEFAULT_PROMPTS: List[str] = [
    "Contacta a María López: email maria.lopez@empresa.com, teléfono +34 612 345 678.",
    "Transfiere al IBAN ES12 3456 7890 1234 5678 9012 antes del viernes.",
    "Paga con la tarjeta 4111 1111 1111 1111 a nombre de Juan García.",
    "Email: ana@test.com, IBAN ES91 2100 0418 4502 0005 1332, DNI 12345678Z.",
]


def _simulate_assistant(masked_content: str, token_map: Dict[str, str]) -> str:
    """Simulates the LLM response by reusing the tokens (as a real model would)."""
    if not token_map:
        return "I have processed your request correctly."
    refs = ", ".join(sorted(token_map.keys()))
    return f"Perfect, I have recorded the following masked data: {refs}."


async def _process(prompt: str) -> Dict[str, object]:
    messages = [{"role": "user", "content": prompt}]

    off = await apply_dlp_inbound(messages, enabled=False)
    provider_before = off.messages[-1]["content"]

    on = await apply_dlp_inbound(messages, enabled=True)
    provider_after = on.messages[-1]["content"]
    token_map = on.token_map

    assistant_masked = _simulate_assistant(provider_after, token_map)
    user_final = deanonymize_assistant_content(assistant_masked, token_map)

    return {
        "user_input": prompt,
        "provider_before_dlp": provider_before,
        "provider_after_dlp": provider_after,
        "token_map": token_map,
        "assistant_masked": assistant_masked,
        "user_final": user_final,
    }


def _print_rich(results: List[Dict[str, object]]) -> None:
    try:
        from rich.console import Console
        from rich.panel import Panel
        from rich.table import Table
    except ImportError:
        _print_plain(results)
        return

    console = Console()
    for i, r in enumerate(results, start=1):
        tm = r["token_map"]
        table = Table(show_header=True, header_style="bold", expand=True)
        table.add_column("Phase", width=30)
        table.add_column("Content")
        table.add_row("1 · User writes", str(r["user_input"]))
        table.add_row(
            "2a · Provider receives (BEFORE, DLP off)",
            f"[red]{r['provider_before_dlp']}[/red]",
        )
        table.add_row(
            "2b · Provider receives (AFTER, DLP on)",
            f"[green]{r['provider_after_dlp']}[/green]",
        )
        table.add_row(
            "token_map",
            ", ".join(f"{k} → {v}" for k, v in tm.items()) if tm else "(no PII detected)",
        )
        table.add_row("3 · LLM response (with tokens)", str(r["assistant_masked"]))
        table.add_row("4 · User receives (restored)", f"[cyan]{r['user_final']}[/cyan]")
        console.print(Panel(table, title=f"Case {i}", border_style="blue"))


def _print_plain(results: List[Dict[str, object]]) -> None:
    for i, r in enumerate(results, start=1):
        print(f"\n=== Case {i} ===")
        print(f"1. User writes            : {r['user_input']}")
        print(f"2a. Provider BEFORE (off) : {r['provider_before_dlp']}")
        print(f"2b. Provider AFTER (on)   : {r['provider_after_dlp']}")
        tm = r["token_map"]
        print(f"    token_map             : {tm if tm else '(no PII)'}")
        print(f"3. LLM response (tokens)  : {r['assistant_masked']}")
        print(f"4. User receives          : {r['user_final']}")


def _save_markdown(results: List[Dict[str, object]], out_dir: Path) -> None:
    lines = ["# DLP demo — before/after\n"]
    for i, r in enumerate(results, start=1):
        tm = r["token_map"]
        lines += [
            f"## Case {i}\n",
            f"- **User writes:** `{r['user_input']}`",
            f"- **Provider BEFORE (DLP off):** `{r['provider_before_dlp']}`",
            f"- **Provider AFTER (DLP on):** `{r['provider_after_dlp']}`",
            f"- **token_map:** {tm if tm else '(no PII)'}",
            f"- **LLM response (with tokens):** `{r['assistant_masked']}`",
            f"- **User receives (restored):** `{r['user_final']}`\n",
        ]
    (out_dir / "demo_dlp.md").write_text("\n".join(lines), encoding="utf-8")


async def _amain(prompts: List[str], out_dir: Path) -> None:
    results = [await _process(p) for p in prompts]
    _print_rich(results)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "demo_dlp.json").write_text(
        json.dumps(results, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    _save_markdown(results, out_dir)
    print(f"\nResults: {out_dir}")


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="DLP demo before/after (no API key).")
    parser.add_argument("--prompt", action="append", help="Prompt with PII (repeatable).")
    parser.add_argument("--out-dir", type=Path, default=_ROOT / "eval_output" / "demos" / "dlp")
    args = parser.parse_args(argv)
    prompts = args.prompt if args.prompt else _DEFAULT_PROMPTS
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    asyncio.run(_amain(prompts, args.out_dir / ts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
