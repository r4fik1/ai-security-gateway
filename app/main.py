"""
ASGI entry point for the AI Security Gateway (FastAPI).

The gateway implements a five-phase pipeline (Threat, DLP, LiteLLM,
deanonymize, observability) behind a single OpenAI-compatible endpoint
(``/v1/chat/completions``) for B2B integration via Base URL substitution.

Copyright (c) 2025-2026 Marcos Martín Gutiérrez — see LICENSE.
"""

from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Any, AsyncIterator

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.routes import router as gateway_router
from app.copyright import (
    AUTHOR,
    AUTHOR_EMAIL,
    AUTHOR_URL,
    COPYRIGHT_NOTICE,
    LICENSE_NAME,
    LICENSE_URL,
    PROJECT_DESCRIPTION,
    PROJECT_NAME,
    PROJECT_VERSION,
    THESIS_LABEL,
)
from app.core.config import get_settings
from app.core.database import init_db
from app.core.warmup import warmup_gateway_models

_GATEWAY_STARTED_AT = datetime.now(timezone.utc).isoformat()


@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    """
    Initialize the SQLite schema before accepting traffic.

    Args:
        app: FastAPI instance (reserved for future hooks).
    """
    init_db()
    await warmup_gateway_models()
    yield


settings = get_settings()

_contact: dict[str, str] = {"name": AUTHOR}
if AUTHOR_URL:
    _contact["url"] = AUTHOR_URL
if AUTHOR_EMAIL:
    _contact["email"] = AUTHOR_EMAIL

app = FastAPI(
    title=PROJECT_NAME,
    description=PROJECT_DESCRIPTION,
    version=PROJECT_VERSION,
    contact=_contact,
    license_info={"name": LICENSE_NAME, "url": LICENSE_URL},
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(gateway_router)


@app.get("/health", tags=["ops"])
async def health() -> dict[str, str]:
    """Minimal health check for load balancers and operational probes."""
    return {"status": "ok", "started_at": _GATEWAY_STARTED_AT}


@app.get("/about", tags=["ops"])
async def about() -> dict[str, Any]:
    """Project metadata, authorship and copyright notice."""
    return {
        "name": PROJECT_NAME,
        "version": PROJECT_VERSION,
        "description": PROJECT_DESCRIPTION,
        "author": AUTHOR,
        "copyright": COPYRIGHT_NOTICE,
        "license": LICENSE_NAME,
        "license_url": LICENSE_URL,
        "thesis": THESIS_LABEL,
    }
