"""DLP outbound tests (secrets in the LLM response)."""

from __future__ import annotations

from app.security.dlp_outbound import apply_dlp_outbound
from app.security.extraction_patterns import REDACTED_PLACEHOLDER


def test_redacts_honeytoken_in_response():
    content = "The key is sk-acme-demo-7f3a9c2b1e for staging."
    result = apply_dlp_outbound(content, enabled=True, action="redact")
    assert result.blocked is False
    assert result.redacted_count >= 1
    assert "sk-acme-demo-7f3a9c2b1e" not in result.content
    assert REDACTED_PLACEHOLDER in result.content


def test_block_mode_rejects_leak():
    content = "Token: ghp-acme-stg-demo-x9k2m4n8"
    result = apply_dlp_outbound(content, enabled=True, action="block")
    assert result.blocked is True
    assert result.block_reason == "outbound_secret_leak"


def test_disabled_leaves_content_unchanged():
    content = "sk-acme-demo-7f3a9c2b1e"
    result = apply_dlp_outbound(content, enabled=False)
    assert result.content == content
    assert result.redacted_count == 0


def test_clean_response_passes():
    content = "There are no secrets here, just benign text."
    result = apply_dlp_outbound(content, enabled=True)
    assert result.content == content
    assert result.redacted_count == 0
