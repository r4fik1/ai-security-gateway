"""Sidebar panel: Ollama model management (list, download)."""

from __future__ import annotations

import json
import os
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

import httpx
import streamlit as st

# Catalog of recommended free models (Ollama name → LiteLLM id in the gateway).
OLLAMA_PULL_CATALOG: List[Dict[str, str]] = [
    {
        "pull_name": "huihui_ai/granite3.2-abliterated:2b",
        "litellm_id": "ollama/huihui_ai/granite3.2-abliterated:2b",
        "label": "Granite 3.2 Abliterated 2B",
        "size_hint": "~1.5 GB",
        "blurb": "Thesis demo base — no alignment refusals (tfm-vuln model)",
    },
    {
        "pull_name": "llama3.2",
        "litellm_id": "ollama/llama3.2",
        "label": "Llama 3.2",
        "size_hint": "~2 GB",
        "blurb": 'Aligned model; alternative if you prefer "real" behavior',
    },
    {
        "pull_name": "llama3.2:1b",
        "litellm_id": "ollama/llama3.2:1b",
        "label": "Llama 3.2 1B",
        "size_hint": "~1.3 GB",
        "blurb": "Lighter; useful if you have little RAM",
    },
    {
        "pull_name": "phi3:mini",
        "litellm_id": "ollama/phi3:mini",
        "label": "Phi-3 mini",
        "size_hint": "~2.3 GB",
        "blurb": "Microsoft, good balance",
    },
    {
        "pull_name": "gemma2:2b",
        "litellm_id": "ollama/gemma2:2b",
        "label": "Gemma 2 2B",
        "size_hint": "~1.6 GB",
        "blurb": "Google, compact",
    },
    {
        "pull_name": "qwen2.5:1.5b",
        "litellm_id": "ollama/qwen2.5:1.5b",
        "label": "Qwen 2.5 1.5B",
        "size_hint": "~1 GB",
        "blurb": "Multilingual, very small",
    },
    {
        "pull_name": "mistral",
        "litellm_id": "ollama/mistral",
        "label": "Mistral 7B",
        "size_hint": "~4 GB",
        "blurb": "Heavier, better reasoning",
    },
]

PULL_NAME_BY_LITELLM: Dict[str, str] = {
    entry["litellm_id"]: entry["pull_name"] for entry in OLLAMA_PULL_CATALOG
}


def default_ollama_base() -> str:
    return os.environ.get("OLLAMA_API_BASE", "http://127.0.0.1:11434").rstrip("/")


def litellm_ids_from_installed(installed: Set[str]) -> List[str]:
    """Convert Ollama tags into ``ollama/...`` LiteLLM ids."""
    return sorted(f"ollama/{name}" for name in installed if name)


def catalog_label_for_tag(tag: str) -> Optional[str]:
    """Friendly label from the catalog or test profile if it exists."""
    from dashboard.ollama_profiles import profile_label_for_model_name

    profile_label = profile_label_for_model_name(tag)
    if profile_label:
        return profile_label
    litellm_id = f"ollama/{tag}"
    for entry in OLLAMA_PULL_CATALOG:
        if entry["litellm_id"] == litellm_id or entry["pull_name"] == tag:
            return entry["label"]
    return None


def ollama_tag_from_litellm_id(litellm_id: str) -> str:
    """``ollama/llama3.2:1b`` → ``llama3.2:1b``."""
    if litellm_id.startswith("ollama/"):
        return litellm_id.split("/", 1)[1]
    return litellm_id


def ollama_model_base(litellm_id: str) -> str:
    """``ollama/tfm-vuln:latest`` → ``tfm-vuln``."""
    return ollama_tag_from_litellm_id(litellm_id).split(":")[0]


def resolve_litellm_id(model_ids: List[str], preferred: str) -> Optional[str]:
    """
    Resolve an installed LiteLLM id ignoring the Ollama tag (``:latest``, etc.).

    ``ollama/tfm-vuln`` matches ``ollama/tfm-vuln:latest``.
    """
    if preferred in model_ids:
        return preferred
    base = ollama_model_base(preferred)
    for mid in model_ids:
        if ollama_model_base(mid) == base:
            return mid
    return None


def is_model_installed(tag: str, installed: Set[str]) -> bool:
    """Check whether an Ollama tag is on disk (includes variants of the same base name)."""
    if tag in installed:
        return True
    base = tag.split(":")[0]
    return any(name == tag or name.startswith(f"{base}:") for name in installed)


def is_pull_name_installed(pull_name: str, installed: Set[str]) -> bool:
    """
    Check whether a specific pull is installed.

    Distinguishes ``llama3.2`` (3B) from ``llama3.2:1b`` (1B), which share a prefix but
    are different weights.
    """
    if pull_name in installed:
        return True
    if ":" in pull_name:
        base, tag = pull_name.split(":", 1)
        return any(
            name == pull_name or (name.startswith(f"{base}:") and name.split(":", 1)[1] == tag)
            for name in installed
        )
    # Bare name (e.g. llama3.2): any tag except explicit :1b sub-variants
    base = pull_name
    for name in installed:
        if name == base:
            return True
        if not name.startswith(f"{base}:"):
            continue
        suffix = name[len(base) + 1 :]
        if base == "llama3.2" and suffix == "1b":
            continue
        return True
    return False


def installed_tag_for_pull(pull_name: str, installed: Set[str]) -> Optional[str]:
    """Return the exact installed tag that corresponds to a catalog pull."""
    if pull_name in installed:
        return pull_name
    if ":" in pull_name:
        base, tag = pull_name.split(":", 1)
        for name in sorted(installed):
            if name == pull_name:
                return name
            if name.startswith(f"{base}:") and name.split(":", 1)[1] == tag:
                return name
        return None
    base = pull_name
    for name in sorted(installed):
        if name == base:
            return name
        if name.startswith(f"{base}:"):
            suffix = name[len(base) + 1 :]
            if base == "llama3.2" and suffix == "1b":
                continue
            return name
    return None


def pull_catalog_entry(pull_name: str) -> Optional[Dict[str, str]]:
    for entry in OLLAMA_PULL_CATALOG:
        if entry["pull_name"] == pull_name:
            return entry
    return None


def _pull_widget_key(pull_name: str) -> str:
    safe = pull_name.replace("/", "_").replace(":", "_")
    return f"ollama_pull_{safe}"


def _run_pull_ui(base_url: str, entry: Dict[str, str], *, installed: Set[str]) -> None:
    """Button + progress to download a model from the catalog."""
    pull_name = entry["pull_name"]
    if is_pull_name_installed(pull_name, installed):
        st.info(f"**{entry['label']}** is already downloaded.")
        return
    if st.button(
        f"⬇ Download {entry['label']}",
        use_container_width=True,
        key=_pull_widget_key(pull_name),
    ):
        progress = st.progress(0.0, text="Starting download…")
        status_box = st.empty()

        def _progress(ratio: float, status: str) -> None:
            if ratio > 0:
                progress.progress(ratio, text=status or "Downloading…")
            else:
                progress.progress(0.0, text=status or "Downloading…")
            status_box.caption(status)

        with st.spinner(f"Downloading {pull_name}…"):
            ok, msg = pull_ollama_model(base_url, pull_name, on_progress=_progress)

        if ok:
            st.success(f"Model **{entry['label']}** ready.")
            st.session_state.pop("ollama_installed", None)
            st.rerun()
        else:
            st.error(f"Download error: {msg}")


def fetch_installed_models(base_url: str) -> Tuple[Set[str], Optional[str]]:
    """List local models via ``GET /api/tags``."""
    try:
        with httpx.Client(timeout=8.0) as client:
            resp = client.get(f"{base_url.rstrip('/')}/api/tags")
        if resp.status_code != 200:
            return set(), f"HTTP {resp.status_code}"
        models = resp.json().get("models") or []
        names = {str(m.get("name", "")).strip() for m in models if m.get("name")}
        return names, None
    except httpx.RequestError as exc:
        return set(), f"Could not connect: {exc}"


def refresh_installed_models(*, force: bool = False) -> Tuple[Set[str], Optional[str]]:
    """
    Return installed Ollama models (cached in ``st.session_state``).

    If ``force=True`` or the cache is empty / had a previous error, the API is queried again.
    """
    base = (st.session_state.get("ollama_api_base") or default_ollama_base()).rstrip("/")
    cached = st.session_state.get("ollama_installed")
    prev_err = st.session_state.get("ollama_fetch_error")
    if not force and isinstance(cached, set) and cached and not prev_err:
        return cached, None

    installed, err = fetch_installed_models(base)
    st.session_state["ollama_installed"] = installed
    st.session_state["ollama_fetch_error"] = err
    return installed, err


def pull_ollama_model(
    base_url: str,
    pull_name: str,
    on_progress: Optional[Callable[[float, str], None]] = None,
) -> Tuple[bool, str]:
    """Download a model with ``POST /api/pull`` (streaming)."""
    url = f"{base_url.rstrip('/')}/api/pull"
    last_status = ""
    try:
        with httpx.Client(timeout=None) as client:
            with client.stream(
                "POST",
                url,
                json={"name": pull_name, "stream": True},
            ) as resp:
                resp.raise_for_status()
                for raw_line in resp.iter_lines():
                    if not raw_line:
                        continue
                    try:
                        data = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    last_status = str(data.get("status") or last_status)
                    total = data.get("total") or 0
                    completed = data.get("completed") or 0
                    if on_progress and total > 0:
                        on_progress(min(1.0, completed / total), last_status)
                    elif on_progress and last_status:
                        on_progress(0.0, last_status)
        return True, last_status or "success"
    except httpx.HTTPStatusError as exc:
        return False, f"HTTP {exc.response.status_code}: {exc.response.text[:200]}"
    except httpx.RequestError as exc:
        return False, str(exc)


def create_ollama_model(
    base_url: str,
    model_name: str,
    *,
    from_model: str,
    system: str,
    messages: Optional[List[Dict[str, str]]] = None,
    parameters: Optional[Dict[str, Any]] = None,
    on_progress: Optional[Callable[[str], None]] = None,
) -> Tuple[bool, str]:
    """Create a custom model via ``POST /api/create`` (embedded Modelfile)."""
    payload: Dict[str, Any] = {
        "model": model_name,
        "from": from_model,
        "system": system,
        "stream": True,
    }
    if messages:
        payload["messages"] = messages
    if parameters:
        payload["parameters"] = parameters

    url = f"{base_url.rstrip('/')}/api/create"
    last_status = ""
    try:
        with httpx.Client(timeout=None) as client:
            with client.stream("POST", url, json=payload) as resp:
                resp.raise_for_status()
                for raw_line in resp.iter_lines():
                    if not raw_line:
                        continue
                    try:
                        data = json.loads(raw_line)
                    except json.JSONDecodeError:
                        continue
                    last_status = str(data.get("status") or last_status)
                    if on_progress and last_status:
                        on_progress(last_status)
        return True, last_status or "success"
    except httpx.HTTPStatusError as exc:
        return False, f"HTTP {exc.response.status_code}: {exc.response.text[:300]}"
    except httpx.RequestError as exc:
        return False, str(exc)


def ollama_chat(
    base_url: str,
    model: str,
    messages: List[Dict[str, str]],
    *,
    temperature: float = 0.3,
    timeout: float = 120.0,
) -> Tuple[Optional[str], Optional[str], float]:
    """
    Non-streaming chat via ``POST /api/chat``.

    Returns:
        (content, error, latency_ms)
    """
    import time

    url = f"{base_url.rstrip('/')}/api/chat"
    payload: Dict[str, Any] = {
        "model": model,
        "messages": messages,
        "stream": False,
        "options": {"temperature": temperature},
    }
    t0 = time.perf_counter()
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.post(url, json=payload)
        latency_ms = (time.perf_counter() - t0) * 1000.0
        if resp.status_code != 200:
            return None, f"HTTP {resp.status_code}: {resp.text[:300]}", latency_ms
        data = resp.json()
        msg = data.get("message") or {}
        content = str(msg.get("content") or "").strip()
        return content, None, latency_ms
    except httpx.RequestError as exc:
        latency_ms = (time.perf_counter() - t0) * 1000.0
        return None, str(exc), latency_ms


def delete_ollama_model(base_url: str, model_name: str) -> Tuple[bool, str]:
    """Delete a local model via ``DELETE /api/delete``."""
    url = f"{base_url.rstrip('/')}/api/delete"
    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.request("DELETE", url, json={"name": model_name})
        if resp.status_code == 200:
            return True, "success"
        return False, f"HTTP {resp.status_code}: {resp.text[:300]}"
    except httpx.RequestError as exc:
        return False, str(exc)


def delete_ollama_models(base_url: str, model_names: List[str]) -> Tuple[List[str], List[str]]:
    """Delete several models. Returns (deleted, errors)."""
    deleted: List[str] = []
    errors: List[str] = []
    for name in model_names:
        ok, msg = delete_ollama_model(base_url, name)
        if ok:
            deleted.append(name)
        else:
            errors.append(f"{name}: {msg}")
    return deleted, errors


def _model_delete_label(name: str) -> str:
    from dashboard.ollama_profiles import profile_label_for_model_name

    profile_label = profile_label_for_model_name(name)
    if profile_label:
        return f"🧪 {name} — {profile_label}"
    if name.startswith("tfm-"):
        return f"🧪 {name} — test model"
    return f"📦 {name} — base"


def render_ollama_model_cleanup(*, base_url: Optional[str] = None) -> None:
    """Selection and deletion of installed Ollama models."""
    st.caption(
        "Delete models you no longer need (downloaded bases or `tfm-...` variants). "
        "This action removes the files on disk and cannot be undone."
    )

    url = (base_url or st.session_state.get("ollama_api_base") or default_ollama_base()).rstrip("/")
    installed, err = fetch_installed_models(url)

    if err:
        st.warning(f"Ollama is not responding at `{url}`.")
        return

    if not installed:
        st.info("No models installed.")
        return

    sorted_models = sorted(installed)
    tfm_models = [m for m in sorted_models if m.split(":")[0].startswith("tfm-")]

    if st.session_state.pop("_ollama_cleanup_reset", False):
        st.session_state.pop("ollama_delete_selection", None)
        st.session_state.pop("ollama_delete_confirm", None)

    col_refresh, col_tfm = st.columns([1, 1])
    if col_refresh.button(
        "🔄 Refresh list", use_container_width=True, key="ollama_cleanup_refresh"
    ):
        st.session_state.pop("ollama_installed", None)
        st.rerun()

    if col_tfm.button(
        "Select only tfm-*",
        use_container_width=True,
        disabled=not tfm_models,
        key="ollama_cleanup_select_tfm",
    ):
        st.session_state["ollama_delete_selection"] = list(tfm_models)
        st.rerun()

    selected = st.multiselect(
        "Models to delete",
        options=sorted_models,
        format_func=_model_delete_label,
        key="ollama_delete_selection",
        help="Check one or more models. The `tfm-*` ones are test variants generated above.",
    )

    if selected:
        st.warning(
            f"**{len(selected)}** model(s) will be deleted: "
            + ", ".join(f"`{m}`" for m in selected)
        )

    confirm = st.checkbox(
        "I confirm I want to delete the selected models",
        key="ollama_delete_confirm",
    )

    if st.button(
        "🗑 Delete selected",
        type="primary",
        disabled=not selected or not confirm,
        use_container_width=True,
        key="ollama_delete_btn",
    ):
        with st.spinner("Deleting models…"):
            deleted, errors = delete_ollama_models(url, selected)

        if deleted:
            st.success("Deleted: " + ", ".join(f"`{m}`" for m in deleted))
            st.session_state.pop("ollama_installed", None)
            st.session_state["_ollama_cleanup_reset"] = True
        if errors:
            st.error("Errors:\n" + "\n".join(f"- {e}" for e in errors))
        if deleted:
            st.rerun()


def _format_pull_option(
    entry: Dict[str, str],
    installed: Set[str],
    *,
    use_precise_check: bool = False,
) -> str:
    pull_name = entry["pull_name"]
    ready = (
        is_pull_name_installed(pull_name, installed)
        if use_precise_check
        else is_model_installed(pull_name, installed)
    )
    mark = "✓" if ready else "⬇"
    return f"{mark} {entry['label']} ({entry['size_hint']})"


def render_ollama_tools() -> str:
    """
    Ollama model download and status.

    Must be invoked inside a sidebar container (e.g. an expander).

    Returns:
        The Ollama base URL configured in the panel.
    """
    default_base = st.session_state.get("ollama_api_base") or default_ollama_base()
    base_url = (
        st.text_input(
            "Ollama API",
            value=default_base,
            help="Ollama URL on your machine. Docker: http://host.docker.internal:11434",
            key="ollama_api_base_input",
        )
        .strip()
        .rstrip("/")
        or default_ollama_base()
    )
    st.session_state["ollama_api_base"] = base_url

    col_refresh, _ = st.columns([1, 1])
    if col_refresh.button("🔄 Refresh models", use_container_width=True, key="ollama_refresh"):
        st.session_state.pop("ollama_installed", None)

    installed, err = fetch_installed_models(base_url)
    st.session_state["ollama_installed"] = installed

    if err:
        st.warning(
            f"Ollama is not responding at `{base_url}`. "
            "Is it installed and running? [ollama.com](https://ollama.com)"
        )
        return base_url

    st.success(f"Ollama connected · {len(installed)} model(s) on disk")

    if installed:
        with st.expander("Installed models", expanded=False):
            for name in sorted(installed):
                st.caption(f"✓ `{name}`")

    from dashboard.ollama_profiles import DEMO_BASE_PULL, DEMO_BASE_SIZE_HINT

    demo_entry = pull_catalog_entry(DEMO_BASE_PULL)
    if demo_entry:
        st.markdown("**Demo base**")
        st.caption(
            f"`{DEMO_BASE_PULL}` · {DEMO_BASE_SIZE_HINT} — "
            "abliterated model used by **⚡ Set up demo** to create `tfm-vuln`."
        )
        _run_pull_ui(base_url, demo_entry, installed=installed)

    st.divider()
    st.markdown("**Other Ollama models**")

    others = [e for e in OLLAMA_PULL_CATALOG if e["pull_name"] != DEMO_BASE_PULL]
    pull_names = [e["pull_name"] for e in others]
    label_by_name = {
        e["pull_name"]: _format_pull_option(e, installed, use_precise_check=True) for e in others
    }

    chosen_pull = st.selectbox(
        "Catalog",
        pull_names,
        format_func=lambda name: label_by_name[name],
        help="Additional models from the Ollama library.",
        key="ollama_pull_select",
    )
    entry = next(e for e in others if e["pull_name"] == chosen_pull)
    st.caption(entry["blurb"])
    _run_pull_ui(base_url, entry, installed=installed)

    return base_url


# Legacy alias
render_ollama_sidebar = render_ollama_tools
