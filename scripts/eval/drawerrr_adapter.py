"""Offline adapter for the Drawerrr `data_leakage` evaluation harness.

Runs AI Security Gateway's local inbound PII DLP (regex + bilingual EN/ES spaCy
NER) and outbound secret/credential redaction without making any network calls
(honors ``DRAWERRR_NO_NETWORK=1``).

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

from app.security.dlp_engine import mask_pii  # noqa: E402
from app.security.dlp_outbound import apply_dlp_outbound  # noqa: E402


def redact(text: str) -> str:
    """Apply inbound PII masking and outbound secret redaction to ``text``."""
    masked, _ = mask_pii(text)
    outbound = apply_dlp_outbound(masked, enabled=True, action="redact")
    return outbound.content
