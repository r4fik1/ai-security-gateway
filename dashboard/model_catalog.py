"""LiteLLM model catalog for the dashboard."""

from __future__ import annotations

import os
from typing import Dict, List, Optional

MODEL_CATALOG: List[Dict[str, str]] = [
    {
        "id": "ollama/llama3.2:1b",
        "label": "llama3.2:1b",
        "kind": "local",
        "provider": "ollama",
        "hint": "Local · Ollama · free",
    },
    {
        "id": "ollama/llama3.2",
        "label": "llama3.2",
        "kind": "local",
        "provider": "ollama",
        "hint": "Local · Ollama · free",
    },
    {
        "id": "ollama/mistral",
        "label": "mistral (Ollama)",
        "kind": "local",
        "provider": "ollama",
        "hint": "Local · Ollama · free",
    },
    {
        "id": "ollama/phi3:mini",
        "label": "phi3 mini",
        "kind": "local",
        "provider": "ollama",
        "hint": "Local · Ollama · free",
    },
    {
        "id": "ollama/gemma2:2b",
        "label": "gemma2 2b",
        "kind": "local",
        "provider": "ollama",
        "hint": "Local · Ollama · free",
    },
    {
        "id": "ollama/qwen2.5:1.5b",
        "label": "qwen2.5 1.5b",
        "kind": "local",
        "provider": "ollama",
        "hint": "Local · Ollama · free",
    },
    {
        "id": "gpt-4o-mini",
        "label": "gpt-4o-mini",
        "kind": "cloud",
        "provider": "openai",
        "hint": "Cloud · requires OpenAI API key",
    },
    {
        "id": "gpt-4o",
        "label": "gpt-4o",
        "kind": "cloud",
        "provider": "openai",
        "hint": "Cloud · requires OpenAI API key",
    },
    {
        "id": "gpt-3.5-turbo",
        "label": "gpt-3.5-turbo",
        "kind": "cloud",
        "provider": "openai",
        "hint": "Cloud · requires OpenAI API key",
    },
    {
        "id": "claude-3-5-haiku-20241022",
        "label": "claude-3-5-haiku",
        "kind": "cloud",
        "provider": "anthropic",
        "hint": "Cloud · requires Anthropic API key",
    },
    {
        "id": "claude-3-opus-20240229",
        "label": "claude-3-opus",
        "kind": "cloud",
        "provider": "anthropic",
        "hint": "Cloud · requires Anthropic API key",
    },
    {
        "id": "mistral/mistral-small-latest",
        "label": "mistral-small",
        "kind": "cloud",
        "provider": "mistral",
        "hint": "Cloud · requires Mistral API key",
    },
]

MODEL_IDS: List[str] = [m["id"] for m in MODEL_CATALOG]

PROVIDER_LABELS: Dict[str, str] = {
    "ollama": "Ollama (local)",
    "openai": "OpenAI",
    "anthropic": "Anthropic",
    "mistral": "Mistral",
}

ENV_KEY_BY_PROVIDER: Dict[str, str] = {
    "openai": "OPENAI_API_KEY",
    "anthropic": "ANTHROPIC_API_KEY",
    "mistral": "MISTRAL_API_KEY",
}

CLOUD_PROVIDERS: List[Dict[str, str]] = [
    {
        "id": "openai",
        "label": "OpenAI",
        "env_var": "OPENAI_API_KEY",
        "docs_url": "https://platform.openai.com/api-keys",
    },
    {
        "id": "anthropic",
        "label": "Anthropic",
        "env_var": "ANTHROPIC_API_KEY",
        "docs_url": "https://console.anthropic.com/settings/keys",
    },
    {
        "id": "mistral",
        "label": "Mistral",
        "env_var": "MISTRAL_API_KEY",
        "docs_url": "https://console.mistral.ai/api-keys",
    },
]


def cloud_model_entries() -> List[Dict[str, str]]:
    return [m for m in MODEL_CATALOG if m["kind"] == "cloud"]


def cloud_models_by_provider() -> Dict[str, List[Dict[str, str]]]:
    grouped: Dict[str, List[Dict[str, str]]] = {p["id"]: [] for p in CLOUD_PROVIDERS}
    for entry in cloud_model_entries():
        grouped.setdefault(entry["provider"], []).append(entry)
    return grouped


def env_key_for_provider(provider: str) -> Optional[str]:
    var = ENV_KEY_BY_PROVIDER.get(provider)
    if not var:
        return None
    val = os.environ.get(var, "").strip()
    return val or None
