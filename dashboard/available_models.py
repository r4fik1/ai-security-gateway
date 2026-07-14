"""Discovery of available models (Ollama + cloud) for Playground and evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional, Set

from dashboard.model_catalog import (
    MODEL_CATALOG,
    cloud_model_entries,
    env_key_for_provider,
)


def provider_for_model_id(model_id: str) -> str:
    for entry in MODEL_CATALOG:
        if entry["id"] == model_id:
            return entry["provider"]
    if model_id.startswith("ollama/"):
        return "ollama"
    if "/" in model_id:
        return model_id.split("/", 1)[0]
    return "openai"


def model_meta(model_id: str) -> Dict[str, str]:
    for entry in MODEL_CATALOG:
        if entry["id"] == model_id:
            return dict(entry)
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
        "provider": provider_for_model_id(model_id),
        "hint": "Cloud",
        "label": model_id,
    }


def model_option_label(model_id: str) -> str:
    meta = model_meta(model_id)
    icon = "🦙" if meta.get("kind") == "local" else "☁️"
    return f"{icon} {meta['label']} — {meta.get('hint', '')}"


def resolve_provider_api_key(
    provider: str,
    *,
    session_keys: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    env_key = env_key_for_provider(provider)
    if env_key:
        return env_key
    if session_keys:
        val = session_keys.get(provider)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def provider_has_key(
    provider: str,
    *,
    session_keys: Optional[Dict[str, str]] = None,
) -> bool:
    return resolve_provider_api_key(provider, session_keys=session_keys) is not None


def resolve_model_api_key(
    model_id: str,
    *,
    session_keys: Optional[Dict[str, str]] = None,
) -> Optional[str]:
    if model_id.startswith("ollama/"):
        return None
    provider = provider_for_model_id(model_id)
    return resolve_provider_api_key(provider, session_keys=session_keys)


def cloud_model_ids(*, session_keys: Optional[Dict[str, str]] = None) -> List[str]:
    return [
        m["id"]
        for m in cloud_model_entries()
        if provider_has_key(m["provider"], session_keys=session_keys)
    ]


def model_ids_from_installed_and_keys(
    installed: Set[str],
    *,
    session_keys: Optional[Dict[str, str]] = None,
) -> List[str]:
    from dashboard.ollama_panel import litellm_ids_from_installed

    return litellm_ids_from_installed(installed) + cloud_model_ids(session_keys=session_keys)


def pentest_victim_models_from(model_ids: List[str]) -> List[str]:
    """Filter to the pentest victim model (`tfm-vuln`) if installed."""
    from dashboard.ollama_profiles import pentest_victim_models_from as _resolve

    return _resolve(model_ids)


def playground_model_ids(
    installed: Set[str],
    *,
    session_keys: Optional[Dict[str, str]] = None,
) -> List[str]:
    """Playground: installed Ollama + cloud with API key (`tfm-vuln` first if it exists)."""
    all_ids = model_ids_from_installed_and_keys(installed, session_keys=session_keys)
    victims = pentest_victim_models_from(all_ids)
    rest = [m for m in all_ids if m not in victims]
    return victims + rest


def default_model_index(model_ids: List[str]) -> int:
    from dashboard.ollama_panel import resolve_litellm_id

    if not model_ids:
        return 0
    for preferred in ("ollama/tfm-vuln",):
        resolved = resolve_litellm_id(model_ids, preferred)
        if resolved:
            return model_ids.index(resolved)
    for i, model_id in enumerate(model_ids):
        if not model_id.startswith("ollama/"):
            continue
        base = model_id.split("/", 1)[1].split(":")[0]
        if base.startswith("tfm-"):
            return i
    for i, model_id in enumerate(model_ids):
        if model_meta(model_id).get("kind") == "local":
            return i
    try:
        return model_ids.index("gpt-4o-mini")
    except ValueError:
        return 0


@dataclass
class AvailableModelsSnapshot:
    model_ids: List[str]
    ollama_error: Optional[str]
    ollama_count: int
    cloud_count: int


def discover_available_models(
    *,
    ollama_base: Optional[str] = None,
    session_keys: Optional[Dict[str, str]] = None,
    installed: Optional[Set[str]] = None,
) -> AvailableModelsSnapshot:
    """List installed Ollama models + cloud with API key (environment or session)."""
    from dashboard.ollama_panel import default_ollama_base, fetch_installed_models

    ollama_err: Optional[str] = None
    if installed is None:
        base = ollama_base or default_ollama_base()
        installed, ollama_err = fetch_installed_models(base)

    local_ids = model_ids_from_installed_and_keys(installed, session_keys=session_keys)
    cloud_ids = cloud_model_ids(session_keys=session_keys)
    local_only = [m for m in local_ids if m.startswith("ollama/")]

    return AvailableModelsSnapshot(
        model_ids=local_ids,
        ollama_error=ollama_err,
        ollama_count=len(local_only),
        cloud_count=len(cloud_ids),
    )


def session_cloud_keys_from_streamlit() -> Dict[str, str]:
    """Streamlit session keys (empty outside the dashboard)."""
    try:
        import streamlit as st

        raw = st.session_state.get("cloud_api_keys") or {}
        if not isinstance(raw, dict):
            return {}
        return {str(k): str(v).strip() for k, v in raw.items() if isinstance(v, str) and v.strip()}
    except Exception:
        return {}


def build_model_api_keys_map(
    model_ids: List[str],
    *,
    session_keys: Optional[Dict[str, str]] = None,
) -> Dict[str, str]:
    """Map model_id → API key for the X-Gateway-Provider-API-Key header."""
    out: Dict[str, str] = {}
    for model_id in model_ids:
        key = resolve_model_api_key(model_id, session_keys=session_keys)
        if key:
            out[model_id] = key
    return out
