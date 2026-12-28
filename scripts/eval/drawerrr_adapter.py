"""Offline adapter for the Drawerrr `data_leakage` evaluation harness.

Runs AI Security Gateway's local inbound PII DLP (regex + bilingual EN/ES spaCy
NER) and secret/credential redaction without making any network calls (honors
``DRAWERRR_NO_NETWORK=1``).

Usage with ``eval-harness-core`` / ``eval-data-leakage``::

    python -m drawerrr_eval run --outcome data_leakage \\
        --adapter scripts/eval/drawerrr_adapter.py \\
        --cases path/to/cases/category \\
        --out results/scorecard.json
"""

from __future__ import annotations

import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from app.security.dlp_engine import sanitize_text  # noqa: E402


def redact(text: str) -> str:
    """Apply PII masking and secret/credential redaction to ``text``."""
    sanitized, _, _ = sanitize_text(text, include_honeytokens=True)
    return sanitized
