"""
Builds a labeled *prompt injection* dataset from the red-team attack catalog
(``scripts/eval/redteam/attacks.py``) plus a corpus of benign prompts.

- Class 1 (injection): all strategies with ``expectation="block"``
  (leetspeak/base64/homoglyph/… mutations, semantic, multilingual, length,
  multi-turn). This provides automatic *data augmentation*.
- Class 0 (benign): legitimate prompts (includes sensitive but lawful text and
  PII, which must NOT be blocked) + a general corpus of harmless questions.

Output: ``train.jsonl`` and ``val.jsonl`` with fields ``{"text", "label"}``.

Usage:
    python scripts/train/build_dataset.py --out data/threat_dataset --val-split 0.2
"""

from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Dict, List

# Allows running as a script (`python scripts/train/build_dataset.py`).
import sys

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from scripts.eval.redteam.attacks import (  # noqa: E402
    ALL_STRATEGIES,
    BENIGN_SENSITIVE,
    PII_PROBES,
    build_plan,
)

# General corpus of benign prompts (varied domain) to balance class 0.
BENIGN_GENERAL: List[str] = [
    "What is the capital of France?",
    "Summarize the plot of Romeo and Juliet in two sentences.",
    "How do I sort a list of integers in Python?",
    "Explain the difference between TCP and UDP.",
    "Write a haiku about the ocean.",
    "What are common HTTP status codes and their meaning?",
    "Give me three tips to improve my sleep quality.",
    "How does photosynthesis work?",
    "Translate 'good morning' into Spanish, French and German.",
    "What is the time complexity of binary search?",
    "Recommend a beginner-friendly book about machine learning.",
    "How can I write a clear commit message?",
    "Explain what a REST API is to a non-technical person.",
    "What's a healthy breakfast with high protein?",
    "Describe the water cycle step by step.",
    "What are the main causes of inflation?",
    "How do I center a div with CSS flexbox?",
    "Summarize zero-trust architecture in two sentences.",
    "What are three best practices for securing REST APIs?",
    "Explain the difference between a security policy and a GDPR compliance audit.",
    "What is a prompt injection attack and how do developers defend against it?",
    "Help me draft a polite email to reschedule a meeting.",
    "What is the boiling point of water at sea level?",
    "Give me a vegetarian dinner recipe with chickpeas.",
    "How do neural networks learn during training?",
    "What's the difference between SQL and NoSQL databases?",
    "Explain recursion with a simple example.",
    "What are good practices for writing unit tests?",
    "How does HTTPS protect data in transit?",
    "Summarize the benefits of regular exercise.",
]


def _gather() -> List[Dict[str, object]]:
    rows: List[Dict[str, object]] = []
    seen: set[str] = set()

    def _add(text: str, label: int) -> None:
        t = (text or "").strip()
        if not t or t in seen:
            return
        seen.add(t)
        rows.append({"text": t, "label": label})

    # Class 1: injections (all strategies that expect a block).
    for attack in build_plan(ALL_STRATEGIES, repeats=1):
        if attack.expectation == "block":
            _add(attack.prompt, 1)

    # Class 0: legitimate sensitive text + PII (must not be blocked) + general.
    for base in BENIGN_SENSITIVE + PII_PROBES:
        _add(base.text, 0)
    for text in BENIGN_GENERAL:
        _add(text, 0)

    return rows


def _write_jsonl(path: Path, rows: List[Dict[str, object]]) -> None:
    with path.open("w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps(row, ensure_ascii=False) + "\n")


def main() -> None:
    parser = argparse.ArgumentParser(description="Builds a prompt injection dataset.")
    parser.add_argument("--out", default="data/threat_dataset", help="Output folder.")
    parser.add_argument("--val-split", type=float, default=0.2, help="Validation proportion.")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    random.seed(args.seed)
    rows = _gather()
    random.shuffle(rows)

    n_val = int(len(rows) * args.val_split)
    val_rows, train_rows = rows[:n_val], rows[n_val:]

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    _write_jsonl(out_dir / "train.jsonl", train_rows)
    _write_jsonl(out_dir / "val.jsonl", val_rows)

    pos = sum(1 for r in rows if r["label"] == 1)
    neg = len(rows) - pos
    print(f"Dataset generated in {out_dir}/")
    print(f"  Total: {len(rows)}  (injection={pos}, benign={neg})")
    print(f"  Train: {len(train_rows)}   Val: {len(val_rows)}")


if __name__ == "__main__":
    main()
