"""
Project copyright and authorship metadata (single source of truth).

Use these constants in the API, dashboard, packaging metadata and LICENSE file.
"""

from __future__ import annotations

__all__ = [
    "PROJECT_NAME",
    "PROJECT_DESCRIPTION",
    "PROJECT_VERSION",
    "AUTHOR",
    "AUTHOR_URL",
    "AUTHOR_EMAIL",
    "COPYRIGHT_HOLDER",
    "COPYRIGHT_YEARS",
    "COPYRIGHT_NOTICE",
    "LICENSE_NAME",
    "LICENSE_SPDX",
    "LICENSE_URL",
    "THESIS_LABEL",
]

PROJECT_NAME = "AI Security Gateway"
PROJECT_DESCRIPTION = (
    "OpenAI-compatible security middleware with Threat, DLP and observability "
    "(Master's thesis prototype, UNIR)."
)
PROJECT_VERSION = "0.3.0"

AUTHOR = "Marcos Martín Gutiérrez"
AUTHOR_URL = "https://www.linkedin.com/in/marcos-martin-gutierrez/"
AUTHOR_EMAIL = ""  # Not published; use AUTHOR_URL (LinkedIn) for contact.
COPYRIGHT_HOLDER = AUTHOR
COPYRIGHT_YEARS = "2025-2026"
COPYRIGHT_NOTICE = f"Copyright (c) {COPYRIGHT_YEARS} {COPYRIGHT_HOLDER}. All rights reserved."

# Proprietary, source-available license (not an OSI-approved open-source license).
LICENSE_NAME = "Proprietary Source-Available License"
LICENSE_SPDX = "LicenseRef-Proprietary"
LICENSE_URL = "https://github.com/r4fik1/ai-security-gateway/blob/main/LICENSE"

THESIS_LABEL = "Master's thesis (TFM) — UNIR"
