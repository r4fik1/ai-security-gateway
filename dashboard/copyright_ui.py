"""Reusable copyright notice for the Streamlit dashboard."""

from __future__ import annotations

import streamlit as st

from app.copyright import (
    AUTHOR,
    AUTHOR_URL,
    COPYRIGHT_NOTICE,
    LICENSE_NAME,
    LICENSE_URL,
    PROJECT_NAME,
    PROJECT_VERSION,
    THESIS_LABEL,
)


def render_copyright_footer(*, compact: bool = False) -> None:
    """Render a footer caption with authorship and license."""
    if compact:
        st.caption(f"{COPYRIGHT_NOTICE} {LICENSE_NAME}.")
        return

    st.divider()
    st.caption(
        f"**{PROJECT_NAME}** v{PROJECT_VERSION} · {THESIS_LABEL}  \n"
        f"{COPYRIGHT_NOTICE} Licensed under the [{LICENSE_NAME}]({LICENSE_URL})."
    )
    st.caption(f"Author: [{AUTHOR}]({AUTHOR_URL})")


def render_copyright_panel() -> None:
    """Detailed copyright block for the Information tab."""
    st.markdown("### Copyright & license")
    st.markdown(
        f"""
- **Project:** {PROJECT_NAME} (v{PROJECT_VERSION})
- **Author:** [{AUTHOR}]({AUTHOR_URL})
- **Context:** {THESIS_LABEL}
- **{COPYRIGHT_NOTICE}**
- **License:** [{LICENSE_NAME}]({LICENSE_URL}) — see `LICENSE` in the repository root.

This is proprietary, source-available software. You may view, clone and run it locally
for personal study and non-commercial evaluation. Any commercial use, redistribution or
derivative work requires prior written permission from the author. See `LICENSE` for the
full terms.
"""
    )
