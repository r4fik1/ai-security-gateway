"""Preload ML models at startup (Spacy DLP, DistilBERT L4)."""

from __future__ import annotations

import asyncio
import logging
import os

logger = logging.getLogger(__name__)


def _warmup_sync() -> None:
    from app.security.dlp_engine import warmup_dlp_models
    from app.security.threat_engine import warmup_threat_l4

    warmup_dlp_models()
    warmup_threat_l4()


async def warmup_gateway_models() -> None:
    """
    Preload heavy models in a helper thread.

    Controlled by ``GATEWAY_WARMUP`` (default ``true``). Disable it in
    environments with limited memory or where cold start is acceptable.
    """
    flag = os.getenv("GATEWAY_WARMUP", "true").strip().lower()
    if flag not in ("1", "true", "yes", "on"):
        logger.info("Model warm-up disabled (GATEWAY_WARMUP=%s)", flag)
        return
    logger.info("Preloading DLP (Spacy) and Threat L4 models…")
    await asyncio.to_thread(_warmup_sync)
    logger.info("Model warm-up completed")
