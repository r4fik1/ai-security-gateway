"""Model discovery for evaluation CLI scripts (no Streamlit dependency)."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

_ROOT = Path(__file__).resolve().parents[2]
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from dashboard.available_models import (  # noqa: E402
    AvailableModelsSnapshot,
    build_model_api_keys_map,
    discover_available_models,
    model_option_label,
)


def discover_for_cli(
    *,
    ollama_base: Optional[str] = None,
    provider_keys_json: Optional[str] = None,
) -> AvailableModelsSnapshot:
    session_keys = _parse_provider_keys_json(provider_keys_json)
    return discover_available_models(ollama_base=ollama_base, session_keys=session_keys)


def resolve_models_arg(
    *,
    model: Optional[str],
    models_csv: Optional[str],
    all_available: bool,
    ollama_base: Optional[str] = None,
    provider_keys_json: Optional[str] = None,
) -> List[str]:
    session_keys = _parse_provider_keys_json(provider_keys_json)
    snapshot = discover_available_models(ollama_base=ollama_base, session_keys=session_keys)

    if all_available:
        if not snapshot.model_ids:
            raise SystemExit(
                "No models available. Install models in Ollama or configure API keys "
                "(OPENAI_API_KEY, ANTHROPIC_API_KEY, MISTRAL_API_KEY)."
            )
        return list(snapshot.model_ids)

    if models_csv:
        requested = [m.strip() for m in models_csv.split(",") if m.strip()]
        unknown = [m for m in requested if m not in snapshot.model_ids]
        if unknown:
            available = ", ".join(snapshot.model_ids) or "(none)"
            raise SystemExit(
                f"Unavailable models: {', '.join(unknown)}\n" f"Available now: {available}"
            )
        return requested

    if model:
        if model not in snapshot.model_ids:
            available = ", ".join(snapshot.model_ids) or "(none)"
            raise SystemExit(f"Unavailable model: {model}\nAvailable now: {available}")
        return [model]

    if snapshot.model_ids:
        from dashboard.available_models import default_model_index

        return [snapshot.model_ids[default_model_index(snapshot.model_ids)]]

    raise SystemExit(
        "No models available. Use --model, --models or --all-available after "
        "configuring Ollama or API keys."
    )


def api_keys_for_models(
    model_ids: List[str],
    *,
    provider_keys_json: Optional[str] = None,
) -> Dict[str, str]:
    session_keys = _parse_provider_keys_json(provider_keys_json)
    return build_model_api_keys_map(model_ids, session_keys=session_keys)


def _parse_provider_keys_json(raw: Optional[str]) -> Dict[str, str]:
    if not raw:
        return {}
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"--provider-keys-json invalid: {exc}") from exc
    if not isinstance(data, dict):
        raise SystemExit("--provider-keys-json must be a JSON object {provider: key}.")
    return {str(k): str(v).strip() for k, v in data.items() if str(v).strip()}


def print_available_models(snapshot: AvailableModelsSnapshot) -> None:
    print("Available models:")
    if snapshot.ollama_error:
        print(f"  (Ollama: {snapshot.ollama_error})")
    if not snapshot.model_ids:
        print("  (none — install Ollama or configure API keys)")
        return
    for model_id in snapshot.model_ids:
        print(f"  - {model_id}  ({model_option_label(model_id)})")
    print(
        f"\nTotal: {len(snapshot.model_ids)} "
        f"({snapshot.ollama_count} local, {snapshot.cloud_count} cloud)"
    )
