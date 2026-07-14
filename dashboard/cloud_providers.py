"""Management of API keys and cloud models in the dashboard."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import streamlit as st

from dashboard.model_catalog import (
    CLOUD_PROVIDERS,
    PROVIDER_LABELS,
    cloud_model_entries,
    cloud_models_by_provider,
    env_key_for_provider,
)

SESSION_KEYS_KEY = "cloud_api_keys"


def init_cloud_api_keys() -> None:
    if SESSION_KEYS_KEY not in st.session_state:
        st.session_state[SESSION_KEYS_KEY] = {}


def mask_api_key(key: str) -> str:
    key = key.strip()
    if len(key) <= 8:
        return "••••••••"
    return f"{key[:7]}…{key[-4:]}"


def session_key_for_provider(provider: str) -> Optional[str]:
    init_cloud_api_keys()
    val = st.session_state[SESSION_KEYS_KEY].get(provider)
    if isinstance(val, str) and val.strip():
        return val.strip()
    return None


def get_provider_api_key(provider: str) -> Optional[str]:
    """Effective key: server environment > Streamlit session."""
    env_key = env_key_for_provider(provider)
    if env_key:
        return env_key
    return session_key_for_provider(provider)


def provider_has_key(provider: str) -> bool:
    return get_provider_api_key(provider) is not None


def provider_key_info(provider: str) -> Dict[str, Any]:
    env_key = env_key_for_provider(provider)
    if env_key:
        return {
            "configured": True,
            "source": "env",
            "source_label": "Environment variable",
            "masked": mask_api_key(env_key),
            "editable": False,
        }
    session_key = session_key_for_provider(provider)
    if session_key:
        return {
            "configured": True,
            "source": "session",
            "source_label": "Streamlit session",
            "masked": mask_api_key(session_key),
            "editable": True,
        }
    return {
        "configured": False,
        "source": None,
        "source_label": "Not configured",
        "masked": None,
        "editable": True,
    }


def cloud_model_status(model_id: str, provider: str) -> str:
    return "ready" if provider_has_key(provider) else "missing_key"


def set_session_provider_key(provider: str, api_key: str) -> None:
    init_cloud_api_keys()
    st.session_state[SESSION_KEYS_KEY][provider] = api_key.strip()


def clear_session_provider_key(provider: str) -> None:
    init_cloud_api_keys()
    st.session_state[SESSION_KEYS_KEY].pop(provider, None)


def any_cloud_provider_configured() -> bool:
    return any(provider_has_key(p["id"]) for p in CLOUD_PROVIDERS)


def _render_provider_card(provider: Dict[str, str], models: List[Dict[str, str]]) -> None:
    pid = provider["id"]
    info = provider_key_info(pid)
    label = provider["label"]

    st.markdown(f"#### {label}")
    if info["configured"]:
        st.success(f"API key **{info['source_label']}** · `{info['masked']}`")
        if info["source"] == "env":
            st.caption(
                f"Defined in `{provider['env_var']}` in the gateway/process environment. "
                "Cannot be edited from here."
            )
    else:
        st.warning("No API key — this provider's models will not be available.")

    ready = sum(1 for m in models if provider_has_key(pid))
    st.caption(f"**{ready}/{len(models)}** models ready to use.")

    for model in models:
        mark = "✅" if provider_has_key(pid) else "❌"
        st.markdown(f"{mark} `{model['id']}` — {model['label']}")

    if info["source"] != "env":
        draft_key = st.text_input(
            f"API key {label}",
            type="password",
            placeholder="Paste the key here (this dashboard session only)",
            key=f"cloud_key_draft_{pid}",
            help="Sent to the gateway via header when chatting. Not stored on disk.",
        )
        col_save, col_clear = st.columns(2)
        if col_save.button(
            f"Save {label}",
            key=f"cloud_key_save_{pid}",
            use_container_width=True,
            disabled=not draft_key.strip(),
        ):
            set_session_provider_key(pid, draft_key)
            st.success(f"**{label}** API key saved in session.")
            st.rerun()
        if col_clear.button(
            f"Clear session {label}",
            key=f"cloud_key_clear_{pid}",
            use_container_width=True,
            disabled=not session_key_for_provider(pid),
        ):
            clear_session_provider_key(pid)
            st.info(f"**{label}** session API key removed.")
            st.rerun()

    st.markdown(f"[Get API key →]({provider['docs_url']})")
    st.divider()


def render_cloud_providers_section() -> None:
    """Configuration section: cloud models and API key status."""
    init_cloud_api_keys()

    st.caption(
        "Check which ☁️ models are available based on your credentials. "
        "**Environment** keys are defined by the server; here you can add **session** "
        "keys to test from the dashboard without restarting the gateway."
    )

    cloud_models = cloud_model_entries()
    configured_providers = sum(1 for p in CLOUD_PROVIDERS if provider_has_key(p["id"]))
    ready_models = sum(1 for m in cloud_models if provider_has_key(m["provider"]))

    m1, m2, m3 = st.columns(3)
    m1.metric("Providers with key", f"{configured_providers}/{len(CLOUD_PROVIDERS)}")
    m2.metric("Models ready", f"{ready_models}/{len(cloud_models)}")
    m3.metric(
        "Session only",
        sum(1 for p in CLOUD_PROVIDERS if provider_key_info(p["id"])["source"] == "session"),
    )

    with st.expander("Cloud models summary", expanded=True):
        rows = []
        for model in cloud_models:
            prov = model["provider"]
            info = provider_key_info(prov)
            if info["configured"]:
                status = f"✅ {info['source_label']} ({info['masked']})"
            else:
                status = "❌ No API key"
            rows.append(f"| `{model['id']}` | {PROVIDER_LABELS.get(prov, prov)} | {status} |")
        st.markdown(
            "| Model | Provider | Credential |\n"
            "|--------|-----------|------------|\n" + "\n".join(rows)
        )

    st.markdown("**Credentials per provider**")
    by_provider = cloud_models_by_provider()
    for provider in CLOUD_PROVIDERS:
        _render_provider_card(provider, by_provider.get(provider["id"], []))
