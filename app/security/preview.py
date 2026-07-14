"""
Helper views for the Streamlit playground (no effect on the production API).

Centralizes the five-phase narrative for commercial demos.
"""

from __future__ import annotations

from typing import Any, Dict, List


def build_intercepted_payload_for_playground(
    messages: List[Dict[str, Any]],
    *,
    dlp_enabled: bool,
    threat_enabled: bool,
) -> Dict[str, Any]:
    """
    Build an explanatory JSON of what the gateway intercepts/modifies.

    Args:
        messages: Messages sent to the endpoint.
        dlp_enabled: State of the DLP toggle in the demo.
        threat_enabled: State of the Threat toggle in the demo.

    Returns:
        Serializable dictionary for ``st.json``.
    """
    return {
        "pipeline_phases": [
            "1_threat_inbound",
            "2_dlp_inbound",
            "3_litellm_router",
            "4_deanonymize_outbound",
            "5_observability_async",
        ],
        "messages_as_sent": messages,
        "security_toggles": {
            "dlp_enabled": dlp_enabled,
            "threat_enabled": threat_enabled,
        },
        "note": (
            "Active Threat/DLP apply lightweight real logic (Threat L1–L3) or "
            "placeholders (Threat L4, DLP NER). See the thesis documentation."
        ),
    }
