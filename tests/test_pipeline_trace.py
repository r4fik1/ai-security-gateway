"""Tests for the gateway pipeline trace."""

from __future__ import annotations

from app.security.pipeline_trace import PipelineTrace, parse_trace_header, preview_text
from dashboard.gateway_trace import format_pipeline_log, trace_from_headers


def test_preview_text_truncates():
    long = "a" * 400
    assert preview_text(long, max_len=50).endswith("…")
    assert len(preview_text(long, max_len=50)) == 50


def test_pipeline_trace_roundtrip_header():
    trace = PipelineTrace()
    trace.step("config", "Controls", threat_on=True, dlp_on=True)
    trace.step(
        "dlp_inbound",
        "2 entities",
        before_preview="Contact María",
        after_preview="Contact <PERSON_1>",
        token_map={"<EMAIL_1>": "a@b.com"},
    )
    headers = trace.header()
    assert "X-Gateway-Pipeline-Trace-B64" in headers
    parsed = parse_trace_header(headers)
    assert parsed is not None
    assert len(parsed["steps"]) == 2
    assert parsed["steps"][1]["token_map"]["<EMAIL_1>"] == "a@b.com"


def test_format_pipeline_log_readable():
    trace = PipelineTrace()
    trace.step(
        "dlp_inbound",
        "4 entity(ies) masked",
        before_preview="Contact María López",
        after_preview="Contact <PERSON_1>",
        token_map={"<EMAIL_1>": "maria@empresa.com"},
    )
    text = format_pipeline_log(trace.to_dict())
    assert "DLP inbound" in text
    assert "<EMAIL_1>" in text
    assert "maria@empresa.com" in text


def test_trace_from_headers_lowercase_keys():
    trace = PipelineTrace()
    trace.step("done", "OK", latency_ms=12.3)
    headers = {"x-gateway-pipeline-trace-b64": trace.header()["X-Gateway-Pipeline-Trace-B64"]}
    parsed = trace_from_headers(headers)
    assert parsed is not None
    assert parsed["steps"][0]["phase"] == "done"
