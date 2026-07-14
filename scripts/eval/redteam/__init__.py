"""
Adversarial evaluation utilities (synthetic attacks, extraction, verdicts).

Used by tests, L4 classifier training and threshold scripts.
"""

from __future__ import annotations

from .attacks import ALL_STRATEGIES, Attack, build_plan  # noqa: F401
