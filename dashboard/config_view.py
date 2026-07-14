"""Environment configuration tab (gateway, Ollama, checks)."""

from __future__ import annotations

import httpx
import streamlit as st

from dashboard.ollama_panel import (
    default_ollama_base,
    fetch_installed_models,
    render_ollama_model_cleanup,
    render_ollama_tools,
)


def render_config_tab(*, default_gateway: str) -> None:
    """Configuration page with subtabs per area."""
    if "gateway_url" not in st.session_state:
        st.session_state["gateway_url"] = default_gateway.rstrip("/")

    st.subheader("Configuration")
    st.caption(
        "Gateway, cloud credentials and Ollama. "
        "Demo models are prepared with **⚡ Set up demo** in the sidebar."
    )

    tab_gateway, tab_cloud, tab_ollama, tab_profiles, tab_cleanup = st.tabs(
        [
            "Gateway",
            "Cloud models",
            "Ollama",
            "Test models",
            "Clean up models",
        ]
    )

    with tab_gateway:
        _render_gateway_section(default_gateway)

    with tab_cloud:
        from dashboard.cloud_providers import render_cloud_providers_section

        render_cloud_providers_section()

    with tab_ollama:
        base_url = _render_ollama_download_section()

    ollama_base = base_url or st.session_state.get("ollama_api_base") or default_ollama_base()

    with tab_profiles:
        from dashboard.ollama_profiles import render_test_model_profiles

        render_test_model_profiles(base_url=ollama_base)

    with tab_cleanup:
        render_ollama_model_cleanup(base_url=ollama_base)


def _render_gateway_section(default_gateway: str) -> None:
    from dashboard.gateway_control import (
        fetch_gateway_health,
        is_local_gateway_url,
        restart_gateway,
    )

    st.caption("AI Security Gateway URL. The Playground, metrics and evaluation use this value.")

    col_gateway, col_health, col_restart = st.columns([3, 1, 1])
    with col_gateway:
        gateway_url = st.text_input(
            "Gateway Base URL",
            value=st.session_state["gateway_url"],
            help="E.g. http://localhost:8000 or http://gateway:8000 in Docker Compose.",
            key="config_gateway_url_input",
        ).strip().rstrip("/") or default_gateway.rstrip("/")

    st.session_state["gateway_url"] = gateway_url

    health, health_err = fetch_gateway_health(gateway_url)
    if health:
        started = (health.get("started_at") or "")[:19]
        st.success(f"Gateway online · started {started} UTC" if started else "Gateway online")
    elif health_err:
        st.warning(f"Gateway not responding: {health_err}")

    with col_health:
        st.write("")
        st.write("")
        if st.button("Check", use_container_width=True, key="config_health_btn"):
            _show_gateway_health(gateway_url)

    with col_restart:
        st.write("")
        st.write("")
        restart_disabled = not is_local_gateway_url(gateway_url)
        if st.button(
            "Restart gateway",
            use_container_width=True,
            key="config_restart_gateway_btn",
            disabled=restart_disabled,
            help=(
                "Reloads the gateway's Python code (local uvicorn or Docker). "
                "Only available for localhost."
            ),
        ):
            with st.spinner("Restarting gateway…"):
                ok, msg = restart_gateway(gateway_url)
            if ok:
                st.success(msg)
                new_health, _ = fetch_gateway_health(gateway_url)
                if new_health and new_health.get("started_at"):
                    st.caption(f"New start: {new_health['started_at'][:19]} UTC")
            else:
                st.error(msg)

    if restart_disabled:
        st.caption(
            "Automatic restart only on **localhost**. On remote, restart the service manually."
        )

    with st.expander("Manual restart (terminal)", expanded=False):
        st.markdown(
            """
            **`./start.sh` mode (recommended)**

            Press **Ctrl+C** in the terminal where `start.sh` is running and run it again:

            ```bash
            cd ai-security-gateway
            ./start.sh --local
            ```

            **Gateway only (uvicorn)**

            ```bash
            cd ai-security-gateway
            source .venv/bin/activate
            uvicorn app.main:app --host 0.0.0.0 --port 8000
            ```

            **Docker Compose**

            ```bash
            docker compose restart gateway
            ```
            """
        )


def _render_ollama_download_section() -> str:
    st.caption(
        "Download the **demo base** (Granite Abliterated) or other models via "
        "[Ollama](https://ollama.com). Requires the service to be running."
    )

    left, right = st.columns([1, 1])
    with left:
        base_url = render_ollama_tools()
    with right:
        _render_ollama_help()

    return base_url


def _show_gateway_health(gateway_url: str) -> None:
    try:
        with httpx.Client(timeout=5.0) as client:
            resp = client.get(f"{gateway_url.rstrip('/')}/health")
        if resp.status_code == 200:
            st.success(f"Gateway OK at `{gateway_url}`")
            try:
                body = resp.json()
                if body:
                    st.json(body)
            except Exception:
                st.caption(resp.text[:200])
        else:
            st.error(f"HTTP {resp.status_code}: {resp.text[:300]}")
    except httpx.RequestError as exc:
        st.error(f"Could not connect: {exc}")


def _render_ollama_help() -> None:
    base = st.session_state.get("ollama_api_base", "http://127.0.0.1:11434")
    installed, err = fetch_installed_models(base)

    st.markdown("**Quick status**")
    if err:
        st.warning("Ollama not responding. Install and start the service.")
    else:
        st.info(f"{len(installed)} model(s) ready at `{base}`")

    st.markdown("**Steps**")
    st.markdown(
        "1. Install Ollama\n"
        "2. **Ollama** tab → download **Granite 3.2 Abliterated 2B** (demo base)\n"
        "3. **⚡ Set up demo** in the sidebar (generates `tfm-vuln`)\n"
    )
    st.markdown("**Docker**")
    st.code("OLLAMA_API_BASE=http://host.docker.internal:11434", language="bash")
