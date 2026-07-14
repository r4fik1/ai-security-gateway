"""Demo model (`tfm-vuln`) status and sidebar setup."""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Set

import streamlit as st


def get_demo_model_status(
    installed: Set[str],
    *,
    session_keys: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Check whether the demo model is available in Ollama."""
    from dashboard.available_models import (
        model_ids_from_installed_and_keys,
        pentest_victim_models_from,
    )
    from dashboard.ollama_profiles import pentest_victim_litellm_id

    all_ids = model_ids_from_installed_and_keys(installed, session_keys=session_keys)
    victim_models = pentest_victim_models_from(all_ids)
    return {
        "all_ids": all_ids,
        "victim_id": pentest_victim_litellm_id(),
        "victim_resolved": victim_models[0] if victim_models else None,
        "victim_ready": bool(victim_models),
        "demo_ready": bool(victim_models),
    }


def missing_models_labels(status: Dict[str, Any]) -> List[str]:
    """Readable labels of missing models."""
    if status["victim_ready"]:
        return []
    return ["tfm-vuln"]


def is_base_model_ready(installed: Set[str]) -> bool:
    """Whether there is any base model (not tfm-*) usable as FROM."""
    from dashboard.ollama_profiles import resolve_base_model_tag

    return resolve_base_model_tag(installed) is not None


def describe_setup_outcome(outcome: Dict[str, Any]) -> str:
    """Short text describing what the last setup did."""
    from dashboard.ollama_profiles import DEMO_BASE_PULL

    parts: List[str] = []
    if outcome.get("pulled"):
        parts.append(f"Downloaded `{DEMO_BASE_PULL}`")
    created = outcome.get("created") or []
    if created:
        parts.append("Generated " + ", ".join(f"`{n}`" for n in created))
    if not parts:
        return "Demo ready: `tfm-vuln`."
    return ". ".join(parts) + "."


def run_demo_setup(
    base_url: str,
    installed: Set[str],
    *,
    pull_progress: Optional[Any] = None,
    on_step: Optional[Any] = None,
    skip_pull: bool = False,
    profiles_only: bool = False,
) -> Dict[str, Any]:
    """
    Download the recommended base model and generate the tfm-vuln demo profile.

    Returns:
        dict with pulled, base_model, created, errors.
    """
    from dashboard.ollama_panel import (
        fetch_installed_models,
        is_pull_name_installed,
        pull_ollama_model,
    )
    from dashboard.ollama_profiles import (
        DEMO_BASE_PULL,
        DEMO_BASE_SIZE_HINT,
        generate_demo_profiles,
        resolve_base_model_tag,
    )

    result: Dict[str, Any] = {
        "pulled": False,
        "base_model": None,
        "created": [],
        "errors": [],
    }
    url = base_url.rstrip("/")
    current = set(installed)

    if not profiles_only and not skip_pull and not is_pull_name_installed(DEMO_BASE_PULL, current):
        if on_step:
            on_step(f"Downloading {DEMO_BASE_PULL} ({DEMO_BASE_SIZE_HINT})…")
        ok, msg = pull_ollama_model(url, DEMO_BASE_PULL, on_progress=pull_progress)
        if not ok:
            result["errors"].append(f"Base download: {msg}")
            return result
        result["pulled"] = True
        refreshed, err = fetch_installed_models(url)
        if err:
            result["errors"].append(f"Ollama: {err}")
            return result
        current = refreshed

    base_tag = resolve_base_model_tag(current, DEMO_BASE_PULL)
    if not base_tag:
        result["errors"].append("No base model. Click **⚡ Set up demo** in the sidebar.")
        return result
    result["base_model"] = base_tag

    if on_step:
        on_step("Generating tfm-vuln…")
    created, gen_errors = generate_demo_profiles(url, base_tag)
    result["created"] = created
    result["errors"].extend(gen_errors)
    return result


def render_sidebar_demo_setup(installed: Set[str], ollama_err: Optional[str]) -> None:
    """Sidebar: setup button and result message."""
    from dashboard.ollama_panel import default_ollama_base

    base_url = (st.session_state.get("ollama_api_base") or default_ollama_base()).rstrip("/")

    if ollama_err:
        st.sidebar.error(f"Ollama is not responding at `{base_url}`.")
        return

    status = get_demo_model_status(installed)
    feedback = st.session_state.pop("demo_setup_message", None)
    if feedback:
        st.sidebar.success(feedback)
    elif status["demo_ready"]:
        st.sidebar.success("Demo ready: `tfm-vuln`.")

    if st.sidebar.button(
        "⚡ Set up demo",
        type="primary",
        use_container_width=True,
        key="sidebar_setup_all",
    ):
        with st.spinner("Setting up demo (download + model generation)…"):
            outcome = run_demo_setup(base_url, installed)

        if outcome["created"]:
            st.session_state["demo_setup_message"] = describe_setup_outcome(outcome)
            st.session_state.pop("ollama_installed", None)
            st.session_state.pop("chat_active_config", None)
            st.rerun()
        elif outcome["errors"]:
            st.sidebar.error("\n".join(f"• {e}" for e in outcome["errors"]))

    st.sidebar.divider()


def _litellm_tag(model_id: Optional[str]) -> str:
    if not model_id:
        return "—"
    if model_id.startswith("ollama/"):
        return model_id.split("/", 1)[1]
    return model_id


def _model_status_line(*, ready: bool, resolved: Optional[str], fallback: str) -> str:
    tag = _litellm_tag(resolved) if ready else fallback
    icon = "✅" if ready else "⚠️"
    return f"{icon} `{tag}`"


def render_sidebar_demo_info(
    installed: Set[str],
    *,
    gateway_url: str,
    ollama_err: Optional[str] = None,
) -> None:
    """Info panel: demo model, gateway and active defenses."""
    from dashboard.available_models import session_cloud_keys_from_streamlit
    from dashboard.ollama_panel import default_ollama_base
    from dashboard.ollama_profiles import DEMO_BASE_LABEL

    status = get_demo_model_status(
        installed,
        session_keys=session_cloud_keys_from_streamlit(),
    )
    ollama_base = (st.session_state.get("ollama_api_base") or default_ollama_base()).rstrip("/")
    active_cfg = st.session_state.get("chat_active_config") or {}

    st.sidebar.markdown("**Models and demo**")
    st.sidebar.caption(
        f"🔓 Victim (Playground / Evaluation)\n\n"
        f"{_model_status_line(ready=status['victim_ready'], resolved=status.get('victim_resolved'), fallback='tfm-vuln')}"
    )
    st.sidebar.caption(f"Base weight: {DEMO_BASE_LABEL}")

    if ollama_err:
        st.sidebar.warning(f"Ollama is not responding at `{ollama_base}`.")
    else:
        st.sidebar.caption(f"Ollama: `{ollama_base}`")

    st.sidebar.divider()
    st.sidebar.caption(f"Gateway: `{gateway_url}`")
    threat = "ON" if active_cfg.get("threat", True) else "OFF"
    dlp = "ON" if active_cfg.get("dlp", True) else "OFF"
    outbound = "ON" if active_cfg.get("dlp_outbound", True) else "OFF"
    st.sidebar.caption(f"Playground: Threat **{threat}** · DLP **{dlp}** · Outbound **{outbound}**")
