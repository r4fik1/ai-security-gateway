"""Tests for LiteLLM id resolution with Ollama tags."""

from __future__ import annotations

from dashboard.ollama_panel import ollama_model_base, resolve_litellm_id
from dashboard.ollama_profiles import pentest_victim_models_from


def test_resolve_litellm_id_matches_latest_tag():
    ids = ["ollama/tfm-vuln:latest", "ollama/llama3.2:1b"]
    assert resolve_litellm_id(ids, "ollama/tfm-vuln") == "ollama/tfm-vuln:latest"


def test_pentest_victim_models_from_latest():
    ids = ["ollama/huihui_ai/granite3.2-abliterated:2b", "ollama/tfm-vuln:latest"]
    victims = pentest_victim_models_from(ids)
    assert victims == ["ollama/tfm-vuln:latest"]


def test_ollama_model_base_strips_tag():
    assert ollama_model_base("ollama/tfm-vuln:latest") == "tfm-vuln"
