"""Playground Threat/DLP controls (main tab, not sidebar)."""

from __future__ import annotations

from typing import Any, Callable, Dict, List, Optional, Set

import streamlit as st

L4_MODEL_CHOICES: List[str] = [
    "(gateway config)",
    "fmops/distilbert-prompt-injection",
    "meta-llama/Prompt-Guard-86M",
    "models/threat-clf",
]

NER_LABEL_OPTIONS: List[str] = ["PERSON", "ORG", "LOC", "DATE", "MISC"]


def _security_summary(cfg: Dict[str, Any], *, model_meta: Callable[[str], Dict[str, str]]) -> str:
    parts = [
        f"DLP={'on' if cfg.get('dlp') else 'off'}",
        f"Threat={'on' if cfg.get('threat') else 'off'}",
        f"Outbound={'on' if cfg.get('dlp_outbound', True) else 'off'}",
    ]
    if cfg.get("judge"):
        judge_label = model_meta(cfg.get("judge_model") or "").get("label", "on")
        parts.append(f"L3.5={judge_label}")
    if cfg.get("l4_model"):
        parts.append(f"L4={cfg['l4_model']}")
    ner = cfg.get("ner_labels") or []
    if ner != ["PERSON"]:
        parts.append(f"NER={','.join(ner)}")
    return " · ".join(parts)


def render_playground_security_panel(
    *,
    installed: Set[str],
    model_ids: List[str],
    victims: List[str],
    model_option_label: Callable[[str], str],
    model_meta: Callable[[str], Dict[str, str]],
    default_judge_model: Callable[[List[str]], str],
    default_model_index: Callable[[List[str]], int],
    resolve_provider_api_key: Callable[[str], Optional[str]],
) -> Dict[str, Any]:
    """
    Render Threat/DLP/judge/L4/NER in the Playground tab.

    Updates ``chat_active_config`` in session on every render (no Apply button).
    """
    from dashboard.ollama_profiles import pentest_victim_litellm_id

    active: Dict[str, Any] = dict(st.session_state.get("chat_active_config") or {})
    pref = pentest_victim_litellm_id()
    model = victims[0] if victims else active.get("model") or ""

    with st.container(border=True):
        head_col, clear_col = st.columns([4, 1])
        with head_col:
            st.markdown("**Pipeline security**")
            if model:
                tag = model.split("/")[-1]
                st.caption(f"Victim: `{tag}` · Gateway → Threat → DLP → LLM → DLP outbound")
                if model != pref:
                    st.caption("Using installed tfm variant.")
            else:
                st.caption("Set up **`tfm-vuln`** with **⚡ Set up demo** (sidebar).")
        with clear_col:
            if st.button("🗑 Clear chat", use_container_width=True, key="pg_clear_chat"):
                st.session_state["chat_messages"] = []
                st.session_state.pop("playground_last_case_id", None)
                st.rerun()

        t1, t2, t3 = st.columns(3)
        with t1:
            threat = st.toggle(
                "Enable Threat Detection",
                value=bool(active.get("threat", True)),
                help="Threat Engine L1–L4 (+optional L3.5) + L3 extraction heuristics.",
                key="pg_threat",
            )
        with t2:
            dlp = st.toggle(
                "Enable DLP",
                value=bool(active.get("dlp", True)),
                help="Privacy Engine inbound (PII / NER).",
                key="pg_dlp",
            )
        with t3:
            dlp_outbound = st.toggle(
                "DLP outbound",
                value=bool(active.get("dlp_outbound", True)),
                help="Scans the LLM response for honeytokens and credentials.",
                key="pg_dlp_outbound",
            )

        t4, t5, _ = st.columns(3)
        with t4:
            judge = st.toggle(
                "L3.5 LLM-judge",
                value=bool(active.get("judge", False)),
                help="A second AI that judges the prompt in parallel with L4.",
                key="pg_judge",
            )
        with t5:
            pass

        adv1, adv2 = st.columns(2)
        judge_model = active.get("judge_model") or default_judge_model(model_ids)
        with adv1:
            if judge:
                if model_ids:
                    judge_index = (
                        model_ids.index(judge_model)
                        if judge_model in model_ids
                        else default_model_index(model_ids)
                    )
                    judge_model = st.selectbox(
                        "L3.5 judge model",
                        model_ids,
                        index=judge_index,
                        format_func=model_option_label,
                        key="pg_judge_model",
                    )
                    jmeta = model_meta(judge_model)
                    if jmeta.get("kind") == "cloud" and not resolve_provider_api_key(judge_model):
                        st.warning("Cloud judge without API key — use 🦙 Ollama or Configuration.")
                else:
                    st.warning("No models available for the L3.5 judge.")
                    judge_model = ""
            l4_choice = st.selectbox(
                "L4 model",
                L4_MODEL_CHOICES,
                index=(
                    L4_MODEL_CHOICES.index(active["l4_model"])
                    if active.get("l4_model") in L4_MODEL_CHOICES
                    else 0
                ),
                key="pg_l4_model",
            )
        with adv2:
            ner_labels = st.multiselect(
                "DLP NER entities",
                NER_LABEL_OPTIONS,
                default=active.get("ner_labels") or ["PERSON"],
                key="pg_ner_labels",
            )

        l4_model = None if l4_choice == "(gateway config)" else l4_choice

        cfg: Dict[str, Any] = {
            **active,
            "model": model,
            "provider_api_key": None,
            "dlp": dlp,
            "threat": threat,
            "dlp_outbound": dlp_outbound,
            "judge": judge,
            "judge_model": judge_model,
            "l4_model": l4_model,
            "ner_labels": ner_labels,
        }
        st.caption(f"Active: {_security_summary(cfg, model_meta=model_meta)}")

    st.session_state["chat_active_config"] = cfg
    return cfg
