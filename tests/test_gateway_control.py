"""Tests for operational control of the gateway from the dashboard."""

from __future__ import annotations

from dashboard.gateway_control import (
    fetch_gateway_health,
    gateway_port,
    is_local_gateway_url,
    project_root,
)


def test_is_local_gateway_url():
    assert is_local_gateway_url("http://127.0.0.1:8000") is True
    assert is_local_gateway_url("http://localhost:8000") is True
    assert is_local_gateway_url("https://gateway.example.com") is False


def test_gateway_port_defaults():
    assert gateway_port("http://127.0.0.1:8000") == 8000
    assert gateway_port("http://127.0.0.1:9000") == 9000
    assert gateway_port("http://localhost") == 8000


def test_project_root_exists():
    root = project_root()
    assert (root / "app" / "main.py").is_file()
    assert (root / "dashboard" / "config_view.py").is_file()


def test_fetch_gateway_health_unreachable():
    body, err = fetch_gateway_health("http://127.0.0.1:59999", timeout=0.3)
    assert body is None
    assert err
