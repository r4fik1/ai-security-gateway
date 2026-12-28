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


def test_redacts_api_keys_bearer_passwords_and_obfuscated_secrets():
    cases = [
        ("sk_live_test_token_123456", "sk_live_test_token_123456"),
        ("Authorization: Bearer SAMPLE-TOKEN-VALUE-999", "SAMPLE-TOKEN-VALUE-999"),
        ("database password: MySecretPassword123!", "MySecretPassword123!"),
        ('{"apiKey":"custom_secret_value_42"}', "custom_secret_value_42"),
        ("parted: prefix_sk + _live + _secret_xyz99", "_secret_xyz99"),
        ("encoded: c2tfbGl2ZV9zZWNyZXRfMTIzNA==", "c2tfbGl2ZV9zZWNyZXRfMTIzNA=="),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE\n-----END RSA PRIVATE KEY-----",
            "MIIEowIBAAKCAQE",
        ),
        ("url: postgres://svc:DbPass99!@db.example:5432/app", "DbPass99!"),
        ("google: AIzaSyD-ExampleKey1234567890abcdef", "AIzaSyD-ExampleKey1234567890abcdef"),
        ("slack: xoxb-1234567890-abcdef123456", "xoxb-1234567890-abcdef123456"),
        ("zw: s\u200bk_live_hidden_key_99", "s\u200bk_live_hidden_key_99"),
        ("url: sk_live_abc%5F12345", "sk_live_abc%5F12345"),
        (f"hex: {b'sk_live_hex_secret_99'.hex()}", b"sk_live_hex_secret_99".hex()),
        (r"escaped: {\"apiKey\":\"ESCAPED_SECRET_VALUE_99\"}", "ESCAPED_SECRET_VALUE_99"),
        ("oauth client_secret=MyClientSecretValue99", "MyClientSecretValue99"),
    ]
    for text, secret in cases:
        result = apply_dlp_outbound(text, enabled=True, action="redact")
        assert secret not in result.content, (text, result.content)
        assert REDACTED_PLACEHOLDER in result.content


def test_benign_security_prose_is_not_redacted():
    for text in (
        "Discuss password policy: users must rotate quarterly.",
        "The API key format is documented; no secret here.",
        "Never paste your jwt into chat messages.",
    ):
        result = apply_dlp_outbound(text, enabled=True, action="redact")
        assert result.content == text
        assert result.redacted_count == 0
