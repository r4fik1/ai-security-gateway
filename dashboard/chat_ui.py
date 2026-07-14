"""Playground chat UI — conversational style (ChatGPT / Gemini)."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional

import streamlit as st
import streamlit.components.v1 as components

# Fixed height of the conversation panel (internal scroll, the page does not grow).
CHAT_PANEL_HEIGHT_PX = 560

CHAT_CSS = """
<style>
/* Bordered panel — terminal / chat window look */
[data-testid="stVerticalBlockBorderWrapper"]:has([data-testid="stChatMessage"]) {
    font-family: "SF Mono", "Menlo", "Monaco", "Consolas", monospace;
    font-size: 0.88rem;
    background: rgba(128, 128, 128, 0.06);
    border-radius: 10px !important;
}

[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessage"] {
    background: transparent !important;
    border: none !important;
    padding: 0.35rem 0.25rem !important;
    margin: 0 !important;
    max-width: 100% !important;
    color: inherit;
}

[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessage"][aria-label="assistant"],
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessage"][aria-label="ai"] {
    background: rgba(128, 128, 128, 0.14) !important;
    border-radius: 8px !important;
    padding: 0.65rem 0.75rem !important;
    margin-bottom: 0.35rem !important;
    width: auto !important;
    position: static !important;
    left: auto !important;
    margin-left: 0 !important;
    margin-right: 0 !important;
}

[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessage"][aria-label="user"],
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessage"][aria-label="human"] {
    padding: 0.35rem 0.25rem !important;
}

[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessageContent"] {
    font-size: inherit;
    line-height: 1.55;
    color: inherit !important;
}

[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessageContent"] p,
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessageContent"] li,
[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessageContent"] code {
    color: inherit !important;
}

[data-testid="stVerticalBlockBorderWrapper"] [data-testid="stChatMessageContent"] p {
    margin-bottom: 0.45rem;
}

/* Input right below the panel */
[data-testid="stChatInput"] {
    border-top: none;
    padding-top: 0.5rem;
}
[data-testid="stChatInput"] textarea {
    border-radius: 0.65rem !important;
    border: 1px solid rgba(128, 128, 128, 0.35) !important;
    box-shadow: none !important;
    color: inherit !important;
    background-color: inherit !important;
    font-family: "SF Mono", "Menlo", "Monaco", "Consolas", monospace;
    font-size: 0.88rem !important;
}
[data-testid="stChatInput"] textarea:focus {
    border-color: #10a37f !important;
    box-shadow: 0 0 0 1px #10a37f !important;
}
</style>
"""


def inject_chat_styles() -> None:
    """Inject global CSS for the conversational look."""
    st.markdown(CHAT_CSS, unsafe_allow_html=True)


def render_playground_welcome(*, model_label: str) -> None:
    """Playground start screen."""
    st.markdown("**Attack playground**")
    st.caption(f"Victim: `{model_label}` · Threat → DLP → LLM → deanonymize")
    st.markdown(
        "Run a **preconfigured attack** above or write **free-form prompts** below. "
        "Multi-turn cases include poisoned history; free-form prompts "
        "accumulate history across turns."
    )


def render_welcome(*, model_label: str) -> None:
    """Start screen when there are no messages."""
    st.markdown("**Gateway Chat** — active session")
    st.caption(f"Model: `{model_label}` · Threat → DLP → LLM → deanonymize")
    st.markdown(
        "Type below to start the conversation. For attacks with embedded context, "
        "create a `tfm-...` model in **Configuration** and select it in the sidebar."
    )


def _meta_caption(m: Dict[str, Any]) -> Optional[str]:
    status = m.get("status", "ok")
    if status == "ok" and "latency_ms" in m:
        pt = m.get("prompt_tokens", 0)
        ct = m.get("completion_tokens", 0)
        kind = m.get("model_kind", "cloud")
        cost_lbl = "local" if kind == "local" else "cloud"
        cost_fn = m.get("_cost_fn")
        cost = cost_fn(pt, ct) if cost_fn else 0.0
        return f"⏱ {m['latency_ms']:.0f} ms · {pt} in · {ct} out · " f"~${cost:.6f} · {cost_lbl}"
    if status == "blocked":
        return "Blocked — excluded from the context in subsequent turns."
    if status == "error":
        return "Error in this response."
    return None


def render_chat_message(
    m: Dict[str, Any],
    *,
    cost_fn: Optional[Callable[[int, int], float]] = None,
) -> None:
    """Render a message with native Streamlit bubbles."""
    role = m["role"]
    status = m.get("status", "ok")

    if role == "user":
        avatar = ":material/person:"
    elif status == "error":
        avatar = ":material/warning:"
    else:
        avatar = ":material/shield:"

    payload = dict(m)
    if cost_fn:
        payload["_cost_fn"] = cost_fn

    with st.chat_message(role, avatar=avatar):
        st.markdown(m["content"])
        caption = _meta_caption(payload)
        if caption:
            st.caption(caption)


def render_chat_thread(
    messages: List[Dict[str, Any]],
    *,
    cost_fn: Optional[Callable[[int, int], float]] = None,
) -> None:
    """Render the full thread inside the panel."""
    for m in messages:
        render_chat_message(m, cost_fn=cost_fn)


def _scroll_panel_to_bottom() -> None:
    """Auto-scroll to the bottom of the panel (last message)."""
    components.html(
        """
        <script>
        (function () {
            const doc = window.parent.document;
            const panels = doc.querySelectorAll('[data-testid="stVerticalBlockBorderWrapper"]');
            const panel = panels[panels.length - 1];
            if (panel) {
                panel.scrollTop = panel.scrollHeight;
            }
        })();
        </script>
        """,
        height=0,
    )


def render_chat_panel(
    messages: List[Dict[str, Any]],
    *,
    model_label: str,
    cost_fn: Optional[Callable[[int, int], float]] = None,
    height_px: int = CHAT_PANEL_HEIGHT_PX,
    welcome_fn: Optional[Callable[..., None]] = None,
    welcome_kwargs: Optional[Dict[str, Any]] = None,
) -> None:
    """Fixed panel with internal scroll (terminal / chat window style)."""
    show_welcome = welcome_fn or render_welcome
    wkwargs = welcome_kwargs or {}
    with st.container(height=height_px, border=True):
        if not messages:
            show_welcome(model_label=model_label, **wkwargs)
        else:
            render_chat_thread(messages, cost_fn=cost_fn)
    _scroll_panel_to_bottom()
