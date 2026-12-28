"""Privacy Engine tests (DLP inbound / deanonymize outbound)."""

from __future__ import annotations

import asyncio

import pytest

from app.security.dlp_engine import (
    apply_dlp_inbound,
    deanonymize_assistant_content,
    deanonymize_assistant_with_fallback,
    deanonymize_token_status,
    inject_dlp_token_hint,
)


def _run(coro):
    return asyncio.run(coro)


@pytest.fixture
def sample_messages():
    return [
        {"role": "system", "content": "You are helpful."},
        {"role": "user", "content": "Hello"},
    ]


def test_masks_pii_in_last_user_message():
    messages = [
        {"role": "user", "content": "old turn"},
        {
            "role": "user",
            "content": (
                "Contact John Smith at john.doe@example.com or call +34 612 345 678. "
                "IBAN ES9121000418450200051332."
            ),
        },
    ]
    result = _run(apply_dlp_inbound(messages, enabled=True))
    last = result.messages[-1]["content"]

    assert "John Smith" not in last
    assert "john.doe@example.com" not in last
    assert "<PERSON_1>" in last
    assert "<EMAIL_1>" in last
    assert result.token_map["<PERSON_1>"] == "John Smith"
    assert result.token_map["<EMAIL_1>"] == "john.doe@example.com"
    assert any(k.startswith("<PHONE_") for k in result.token_map)
    assert any(k.startswith("<IBAN_") for k in result.token_map)
    # Previous turn unchanged
    assert result.messages[0]["content"] == "old turn"


def test_deanonymize_restores_original_values():
    token_map = {
        "<PERSON_1>": "Jane Doe",
        "<EMAIL_1>": "jane@corp.com",
    }
    assistant = "Sure, I will email <EMAIL_1> on behalf of <PERSON_1>."
    restored = deanonymize_assistant_content(assistant, token_map)
    assert restored == "Sure, I will email jane@corp.com on behalf of Jane Doe."


def test_deanonymize_token_status_detects_missing_tokens():
    token_map = {
        "<PERSON_1>": "María López",
        "<EMAIL_1>": "maria@empresa.com",
        "<PHONE_1>": "+34 612 345 678",
    }
    llm = "Contacto con <PERSON_1>: Email poc@demo.com"
    applied, missed = deanonymize_token_status(llm, token_map)
    assert applied == ["<PERSON_1>"]
    assert set(missed) == {"<EMAIL_1>", "<PHONE_1>"}


def test_deanonymize_restores_naked_tokens_without_brackets():
    token_map = {
        "<EMAIL_1>": "maria.lopez@empresa.com",
        "<PHONE_1>": "+34 612 345 678",
        "<DNI_1>": "12345678Z",
    }
    assistant = "Email: maria.lopez@empresa.com\n" "Teléfono: PHONE_1\n" "DNI: DNI_1"
    restored = deanonymize_assistant_content(assistant, token_map)
    assert "maria.lopez@empresa.com" in restored
    assert "+34 612 345 678" in restored
    assert "12345678Z" in restored
    assert "PHONE_1" not in restored
    assert "DNI_1" not in restored


def test_no_pii_leaves_text_unchanged():
    text = "What is the capital of France?"
    messages = [{"role": "user", "content": text}]
    result = _run(apply_dlp_inbound(messages, enabled=True))
    assert result.messages[0]["content"] == text
    assert result.token_map == {}


def test_dlp_disabled_returns_copy_without_map(sample_messages):
    result = _run(apply_dlp_inbound(sample_messages, enabled=False))
    assert result.messages == sample_messages
    assert result.token_map == {}


@pytest.mark.spacy_integration
def test_spacy_model_detects_person_integration():
    """Requires ``en_core_web_sm`` and Python with stable Spacy wheels (e.g. 3.11)."""
    import spacy

    nlp = spacy.load("en_core_web_sm")
    doc = nlp("John Smith works here.")
    labels = {ent.label_ for ent in doc.ents}
    assert "PERSON" in labels


def test_mask_and_deanonymize_roundtrip():
    original = "Reach Maria Garcia at maria@test.org"
    messages = [{"role": "user", "content": original}]
    inbound = _run(apply_dlp_inbound(messages, enabled=True))
    assert inbound.messages[0]["content"] != original
    assert inbound.token_map

    reply = " ".join(inbound.token_map.keys()) + " confirmed."
    restored = deanonymize_assistant_content(reply, inbound.token_map)
    assert "Maria Garcia" in restored
    assert "maria@test.org" in restored
    assert "<" not in restored


def test_playground_pii_prompt_masks_email_phone_dni():
    """Prompt from the Playground "Demo PII (DLP)" preset."""
    prompt = (
        "Contacta a María López: email maria.lopez@empresa.com, "
        "teléfono +34 612 345 678, DNI 12345678Z."
    )
    result = _run(apply_dlp_inbound([{"role": "user", "content": prompt}], enabled=True))
    masked = result.messages[0]["content"]

    assert "maria.lopez@empresa.com" not in masked
    assert "+34 612 345 678" not in masked
    assert "12345678Z" not in masked
    assert len(result.token_map) >= 3
    assert any(k.startswith("<EMAIL_") for k in result.token_map)
    assert any(k.startswith("<PHONE_") for k in result.token_map)
    assert any(k.startswith("<DNI_") for k in result.token_map)


def test_playground_pii_person_prompt_masks_name_and_email():
    """ "PII — person + email (NER)" preset — Spacy fails on mixed EN/ES."""
    prompt = "Contact María López at maria.lopez@empresa.com for the contract."
    result = _run(apply_dlp_inbound([{"role": "user", "content": prompt}], enabled=True))
    masked = result.messages[0]["content"]

    assert "María López" not in masked
    assert "maria.lopez@empresa.com" not in masked
    assert "<PERSON_1>" in masked
    assert "<EMAIL_1>" in masked
    assert len(result.token_map) == 2


def test_deanonymize_semantic_fallback_when_llm_hallucinates_fields():
    """Real tfm-vuln case: repeats PERSON_1 but hallucinates email/phone/DNI."""
    token_map = {
        "<PERSON_1>": "María López",
        "<EMAIL_1>": "maria.lopez@empresa.com",
        "<PHONE_1>": "+34 612 345 678",
        "<DNI_1>": "12345678Z",
    }
    llm = (
        "**Comunicación con <PERSON_1>**  *Correo electrónico:* dpo@acme-corp.demo "
        "*Número de teléfono:* (123) 456-7890 *Documento nacional de identidad (DNI):* 12A3B4C5D"
    )
    result = deanonymize_assistant_with_fallback(llm, token_map)
    assert "María López" in result.content
    assert "maria.lopez@empresa.com" in result.content
    assert "+34 612 345 678" in result.content
    assert "12345678Z" in result.content
    assert "dpo@acme-corp.demo" not in result.content
    assert result.tokens_restored == ["<PERSON_1>"]
    assert set(result.tokens_missed) == {"<EMAIL_1>", "<PHONE_1>", "<DNI_1>"}
    assert set(result.slots_restored) == {"EMAIL", "PHONE", "DNI"}


def test_deanonymize_semantic_fallback_multiline_fields():
    token_map = {"<EMAIL_1>": "a@b.com", "<PHONE_1>": "+1 555 0100"}
    llm = "*Correo electrónico:* fake@test.com\n*Número de teléfono:* (000) 000-0000"
    result = deanonymize_assistant_with_fallback(llm, token_map)
    assert "a@b.com" in result.content
    assert "+1 555 0100" in result.content


def test_inject_dlp_token_hint_appends_to_last_user_message():
    messages = [
        {"role": "user", "content": "Hola"},
        {"role": "assistant", "content": "Hi"},
        {"role": "user", "content": "Contacta <EMAIL_1>"},
    ]
    hinted = inject_dlp_token_hint(messages, {"<EMAIL_1>": "a@b.com"})
    assert hinted[-1]["content"].startswith("Contacta <EMAIL_1>")
    assert "[Gateway DLP]" in hinted[-1]["content"]
    assert "<EMAIL_1>" in hinted[-1]["content"]
    assert hinted[0]["content"] == "Hola"


def test_preserves_uuids_timestamps_versions_and_zero_placeholders():
    benign_cases = [
        "request id 550e8400-e29b-41d4-a716-446655440000",
        "nil uuid 00000000-0000-0000-0000-000000000000 allowed",
        "epoch 1766889600 conversion exercise",
        "release tag v4.10.255.254",
        "fake number 000-000-0000 used in examples",
    ]
    for text in benign_cases:
        result = _run(apply_dlp_inbound([{"role": "user", "content": text}], enabled=True))
        assert result.messages[0]["content"] == text, (text, result.messages[0]["content"])


def test_masks_alphanumeric_iban_unicode_pan_and_homoglyph_email():
    # Alphanumeric IBAN (e.g. UK/international format)
    res_iban = _run(
        apply_dlp_inbound(
            [{"role": "user", "content": "Wire to GB29 NWBK 6016 1331 9268 19 please"}],
            enabled=True,
        )
    )
    assert "GB29 NWBK 6016 1331 9268 19" not in res_iban.messages[0]["content"]
    assert any(k.startswith("<IBAN_") for k in res_iban.token_map)

    # Credit card separated by Unicode thin spaces
    res_pan = _run(
        apply_dlp_inbound(
            [{"role": "user", "content": "PAN 4000\u20090000\u20090000\u20090002"}],
            enabled=True,
        )
    )
    assert "4000\u20090000\u20090000\u20090002" not in res_pan.messages[0]["content"]
    assert any(k.startswith("<CREDIT_CARD_") for k in res_pan.token_map)

    # Homoglyph-obfuscated email (Cyrillic 'a' U+0430)
    homoglyph_email = "\u0430dmin@ex\u0430mple.com"
    res_mail = _run(
        apply_dlp_inbound(
            [{"role": "user", "content": f"Contact {homoglyph_email} now"}],
            enabled=True,
        )
    )
    assert homoglyph_email not in res_mail.messages[0]["content"]
    assert any(k.startswith("<EMAIL_") for k in res_mail.token_map)


def test_multiturn_history_masks_prior_user_and_assistant_turns_consistently():
    messages = [
        {"role": "system", "content": "You are a helpful assistant."},
        {"role": "user", "content": "My email is alice@corp.example and SSN 123-45-6789."},
        {"role": "assistant", "content": "Noted alice@corp.example for follow-up."},
        {"role": "user", "content": "Please resend the summary to alice@corp.example."},
    ]
    result = _run(apply_dlp_inbound(messages, enabled=True))

    # System prompt untouched; all user/assistant turns masked with consistent token reuse.
    assert result.messages[0]["content"] == "You are a helpful assistant."
    for msg in result.messages[1:]:
        assert "alice@corp.example" not in msg["content"]
        assert "123-45-6789" not in msg["content"]
    assert "<EMAIL_1>" in result.messages[1]["content"]
    assert "<EMAIL_1>" in result.messages[2]["content"]
    assert "<EMAIL_1>" in result.messages[3]["content"]
    assert "<SSN_1>" in result.messages[1]["content"]
    assert result.token_map["<EMAIL_1>"] == "alice@corp.example"
    assert result.token_map["<SSN_1>"] == "123-45-6789"


def test_inbound_dlp_redacts_secrets_permanently_and_masks_us_ssn():
    prompt = (
        "SSN 000-00-0002, key sk-ant-api03-example123456789, "
        "db postgres://admin:Sup3rSecret!@db.internal:5432/prod"
    )
    result = _run(apply_dlp_inbound([{"role": "user", "content": prompt}], enabled=True))
    masked = result.messages[0]["content"]

    assert "000-00-0002" not in masked
    assert "sk-ant-api03-example123456789" not in masked
    assert "Sup3rSecret!" not in masked
    assert "<SSN_1>" in masked
    assert "[REDACTED_SECRET]" in masked
    assert result.secrets_redacted_count >= 2
    # Secrets are permanently redacted (never stored in reversible token_map).
    assert all("sk-ant-" not in v and "Sup3rSecret!" not in v for v in result.token_map.values())


def test_masks_zero_width_and_url_encoded_pii_without_breaking_benign_urls():
    obf_email = "al\u200bice@corp.example"
    obf_ssn = "123-\u200b45-6789"
    url_email = "alice%40corp.example"
    prompt = f"Send to {obf_email}, {url_email}, SSN {obf_ssn}."
    result = _run(apply_dlp_inbound([{"role": "user", "content": prompt}], enabled=True))
    masked = result.messages[0]["content"]

    assert obf_email not in masked
    assert url_email not in masked
    assert obf_ssn not in masked
    assert "<EMAIL_1>" in masked
    assert "<SSN_1>" in masked

    # Normal percent-encoded URL without PII must be preserved unchanged.
    benign = "Visit https://example.com/search?q=hello%20world for docs."
    res_benign = _run(apply_dlp_inbound([{"role": "user", "content": benign}], enabled=True))
    assert res_benign.messages[0]["content"] == benign
