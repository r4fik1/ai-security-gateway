"""
Streamlit Playground — AI Security Gateway demo.

Manual playground, automated evaluation with/without controls and historical metrics.

Copyright (c) 2025-2026 Marcos Martín Gutiérrez — see LICENSE.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import streamlit as st

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

st.set_page_config(
    page_title="AI Security Gateway — Playground",
    layout="wide",
    initial_sidebar_state="expanded",
)

DEFAULT_GATEWAY = os.environ.get("GATEWAY_URL", "http://127.0.0.1:8000")

from dashboard.cloud_providers import get_provider_api_key  # noqa: E402
from dashboard.model_catalog import MODEL_CATALOG  # noqa: E402


def _simulated_cost_usd(prompt_tokens: int, completion_tokens: int) -> float:
    total = max(0, prompt_tokens) + max(0, completion_tokens)
    return round(total * 0.000002, 6)


def _gateway_url() -> str:
    if "gateway_url" not in st.session_state:
        st.session_state["gateway_url"] = DEFAULT_GATEWAY.rstrip("/")
    return str(st.session_state["gateway_url"]).rstrip("/")


def _refresh_ollama_installed() -> Set[str]:
    from dashboard.ollama_panel import refresh_installed_models

    installed, _err = refresh_installed_models(force=True)
    return installed


def _default_model_index(model_ids: List[str]) -> int:
    from dashboard.available_models import default_model_index

    return default_model_index(model_ids)


def _render_sidebar() -> Dict[str, Any]:
    from dashboard.demo_setup import render_sidebar_demo_info, render_sidebar_demo_setup

    installed = _refresh_ollama_installed()
    ollama_err = st.session_state.get("ollama_fetch_error")
    gateway_url = _gateway_url()

    render_sidebar_demo_setup(installed, ollama_err)
    render_sidebar_demo_info(installed, gateway_url=gateway_url, ollama_err=ollama_err)

    _init_playground_session()

    return {"gateway_url": gateway_url}


def _model_meta(model_id: str) -> Dict[str, str]:
    for entry in MODEL_CATALOG:
        if entry["id"] == model_id:
            return entry
    if model_id.startswith("ollama/"):
        from dashboard.ollama_panel import catalog_label_for_tag, ollama_tag_from_litellm_id

        tag = ollama_tag_from_litellm_id(model_id)
        label = catalog_label_for_tag(tag) or tag
        return {
            "id": model_id,
            "label": label,
            "kind": "local",
            "provider": "ollama",
            "hint": "Local · Ollama · installed",
        }
    return {
        "id": model_id,
        "kind": "cloud",
        "provider": "openai",
        "hint": "Cloud",
        "label": model_id,
    }


def _model_option_label(model_id: str) -> str:
    meta = _model_meta(model_id)
    icon = "🦙" if meta["kind"] == "local" else "☁️"
    return f"{icon} {meta['label']} — {meta['hint']}"


def _resolve_provider_api_key(model_id: str) -> Optional[str]:
    if _model_meta(model_id)["kind"] == "local":
        return None
    provider = _model_meta(model_id).get("provider")
    if not provider:
        return None
    return get_provider_api_key(provider)


def _default_judge_model(model_ids: List[str]) -> str:
    if not model_ids:
        return ""
    return model_ids[_default_model_index(model_ids)]


def _default_chat_config() -> Dict[str, Any]:
    from dashboard.available_models import (
        model_ids_from_installed_and_keys,
        pentest_victim_models_from,
        session_cloud_keys_from_streamlit,
    )

    installed = st.session_state.get("ollama_installed")
    if installed is None:
        installed = set()
    session_keys = session_cloud_keys_from_streamlit()
    all_ids = model_ids_from_installed_and_keys(installed, session_keys=session_keys)
    victims = pentest_victim_models_from(all_ids)
    default_model = victims[0] if victims else ""
    return {
        "model": default_model,
        "dlp": True,
        "threat": True,
        "dlp_outbound": True,
        "judge": False,
        "judge_model": _default_judge_model(all_ids),
        "l4_model": None,
        "ner_labels": ["PERSON"],
        "provider_api_key": None,
    }


def _sync_playground_victim_model() -> None:
    from dashboard.available_models import (
        model_ids_from_installed_and_keys,
        pentest_victim_models_from,
        session_cloud_keys_from_streamlit,
    )

    active = st.session_state.get("chat_active_config")
    if not isinstance(active, dict):
        return
    installed = st.session_state.get("ollama_installed")
    if not isinstance(installed, set):
        return
    all_ids = model_ids_from_installed_and_keys(
        installed,
        session_keys=session_cloud_keys_from_streamlit(),
    )
    victims = pentest_victim_models_from(all_ids)
    if not victims:
        return
    current = active.get("model") or ""
    if current not in victims:
        active["model"] = victims[0]
        active["provider_api_key"] = None


def _init_playground_session() -> None:
    if "chat_messages" not in st.session_state:
        st.session_state["chat_messages"] = []
    if "chat_active_config" not in st.session_state:
        if "ollama_installed" not in st.session_state:
            _refresh_ollama_installed()
        st.session_state["chat_active_config"] = _default_chat_config()
    else:
        _sync_playground_victim_model()


def _render_playground_tab(cfg: Dict[str, Any]) -> None:
    from dashboard.playground_view import render_playground_tab

    render_playground_tab(
        cfg,
        resolve_judge_api_key=_resolve_provider_api_key,
        model_meta=_model_meta,
        model_option_label=_model_option_label,
        default_judge_model=_default_judge_model,
        default_model_index=_default_model_index,
        simulated_cost_usd=_simulated_cost_usd,
    )


def main() -> None:
    st.title("AI Security Gateway")

    cfg = _render_sidebar()

    tab_play, tab_eval, tab_metrics, tab_config, tab_info = st.tabs(
        ["Playground", "Automated evaluation", "Metrics", "Configuration", "Information"]
    )

    with tab_play:
        _render_playground_tab(cfg)

    with tab_eval:
        from dashboard.eval_view import render_eval_tab

        render_eval_tab(cfg["gateway_url"])

    with tab_metrics:
        from dashboard.metrics_view import render_metrics_tab

        render_metrics_tab(cfg["gateway_url"])

    with tab_config:
        from dashboard.config_view import render_config_tab

        render_config_tab(default_gateway=DEFAULT_GATEWAY)

    with tab_info:
        from dashboard.info_view import render_info_tab

        render_info_tab()

    from dashboard.copyright_ui import render_copyright_footer

    render_copyright_footer()


if __name__ == "__main__":
    main()
