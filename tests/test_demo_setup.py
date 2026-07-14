"""Tests for demo setup."""

from dashboard.demo_setup import (
    describe_setup_outcome,
    get_demo_model_status,
    missing_models_labels,
)
from dashboard.ollama_panel import is_pull_name_installed
from dashboard.ollama_profiles import (
    DEMO_BASE_PULL,
    DEMO_BASE_PULL_LIGHT,
    resolve_base_model_tag,
)

GRANITE = "huihui_ai/granite3.2-abliterated:2b"


def test_demo_status_when_victim_installed():
    installed = {"tfm-vuln:latest", GRANITE}
    status = get_demo_model_status(installed)
    assert status["victim_ready"] is True
    assert status["demo_ready"] is True
    assert missing_models_labels(status) == []


def test_demo_status_when_victim_missing():
    installed = {GRANITE}
    status = get_demo_model_status(installed)
    assert status["demo_ready"] is False
    assert missing_models_labels(status) == ["tfm-vuln"]


def test_describe_setup_outcome():
    msg = describe_setup_outcome({"pulled": True, "created": ["tfm-vuln"]})
    assert "Downloaded" in msg
    assert "tfm-vuln" in msg


def test_is_pull_name_granite_abliterated():
    installed = {GRANITE, "tfm-vuln"}
    assert is_pull_name_installed(DEMO_BASE_PULL, installed) is True


def test_is_pull_name_distinguishes_llama32_from_1b():
    installed = {"llama3.2:1b", "tfm-vuln"}
    assert is_pull_name_installed(DEMO_BASE_PULL_LIGHT, installed) is True
    assert is_pull_name_installed("llama3.2", installed) is False


def test_resolve_base_prefers_granite_demo_pull():
    installed = {GRANITE, "llama3.2:latest", "tfm-vuln:latest"}
    assert resolve_base_model_tag(installed, DEMO_BASE_PULL) == GRANITE


def test_resolve_base_falls_back_to_llama_when_no_granite():
    installed = {"llama3.2:1b", "tfm-vuln"}
    assert resolve_base_model_tag(installed, DEMO_BASE_PULL_LIGHT) == "llama3.2:1b"
