"""Tests for demo profiles (tfm-vuln)."""

from __future__ import annotations

from dashboard.ollama_profiles import (
    TEST_MODEL_PROFILES,
    all_demo_profiles,
    is_leaky_victim_profile,
    is_victim_profile,
    leaky_victim_profiles,
    profile_for_litellm_id,
    tfm_litellm_ids_from_models,
)


def test_demo_catalog_single_victim():
    assert len(TEST_MODEL_PROFILES) == 1
    assert len(all_demo_profiles()) == 1
    assert TEST_MODEL_PROFILES[0]["model_name"] == "tfm-vuln"


def test_victim_role():
    victim = TEST_MODEL_PROFILES[0]
    assert is_victim_profile(victim)
    assert is_leaky_victim_profile(victim)


def test_profile_for_litellm_id():
    v = profile_for_litellm_id("ollama/tfm-vuln")
    assert v is not None and v["id"] == "pentest_victim"
    assert profile_for_litellm_id("ollama/tfm-atk") is None


def test_tfm_filters_victim_only():
    models = ["ollama/tfm-vuln", "ollama/tfm-atk", "ollama/llama3.2:1b"]
    assert tfm_litellm_ids_from_models(models) == ["ollama/tfm-vuln"]


def test_leaky_victim_profiles():
    assert len(leaky_victim_profiles()) == 1
