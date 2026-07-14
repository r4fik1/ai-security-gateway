"""
Gateway security engines (Threat inbound, DLP inbound, deanonymize outbound).

The heavy implementations (Spacy, local HuggingFace models) are completed in
later iterations; the public API already fixes the contract for the thesis.
"""

from app.security.dlp_engine import (
    DLPInboundResult,
    apply_dlp_inbound,
    deanonymize_assistant_content,
)
from app.security.dlp_outbound import DLPOutboundResult, apply_dlp_outbound
from app.security.threat_engine import ThreatInboundResult, run_threat_inbound

__all__ = (
    "DLPInboundResult",
    "DLPOutboundResult",
    "ThreatInboundResult",
    "apply_dlp_inbound",
    "apply_dlp_outbound",
    "deanonymize_assistant_content",
    "run_threat_inbound",
)
