"""
Automatic evaluation tab: compares gateway without controls vs with controls.

Runs ``run_controls_compare.py`` against the running gateway and shows a
PASS/FAIL report, detailed log and per-layer table.
"""

from __future__ import annotations

import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

import streamlit as st

from dashboard.eval_report_ui import (
    EVAL_LAST_STDOUT_KEY,
    render_eval_results,
    render_eval_run_selector,
    set_selected_eval_report,
)

_ROOT = Path(__file__).resolve().parent.parent
_EVAL_DIR = _ROOT / "scripts" / "eval"
_COMPARE_SCRIPT = _EVAL_DIR / "run_controls_compare.py"
_COMPARE_OUT = _ROOT / "eval_output" / "compare"


def _default_victim_model() -> str:
    from dashboard.available_models import (
        model_ids_from_installed_and_keys,
        pentest_victim_models_from,
        session_cloud_keys_from_streamlit,
    )

    installed = st.session_state.get("ollama_installed")
    if not isinstance(installed, set):
        installed = set()
    all_ids = model_ids_from_installed_and_keys(
        installed,
        session_keys=session_cloud_keys_from_streamlit(),
    )
    victims = pentest_victim_models_from(all_ids)
    return victims[0] if victims else "ollama/tfm-vuln"


def _run_compare_subprocess(
    *,
    gateway_url: str,
    model: str,
    include_mock: bool,
) -> tuple[Optional[Path], Optional[str], Optional[str]]:
    ts = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    out_dir = _COMPARE_OUT / ts
    out_dir.mkdir(parents=True, exist_ok=True)

    cmd = [
        sys.executable,
        str(_COMPARE_SCRIPT),
        "--target",
        gateway_url.rstrip("/"),
        "--model",
        model,
        "--out",
        str(_COMPARE_OUT),
    ]
    if include_mock:
        cmd.append("--include-mock-cases")

    try:
        proc = subprocess.run(
            cmd,
            cwd=str(_ROOT),
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return None, "Timeout (>15 min) running the evaluation.", None

    stdout = (proc.stdout or "").strip()
    if proc.returncode != 0:
        err = (proc.stderr or stdout or "").strip()[:1200]
        return None, err or f"Exit code {proc.returncode}", stdout

    runs = sorted(_COMPARE_OUT.glob("*/report.json"), key=lambda p: p.stat().st_mtime)
    if not runs:
        return None, "report.json was not generated", stdout
    return runs[-1], None, stdout


def render_eval_tab(default_gateway: str) -> None:
    """Automatic evaluation tab with/without controls."""
    st.markdown(
        """
        ### Automatic evaluation

        Full test suite against the running gateway:

        - **Legitimate / anti FP** — greetings, GDPR, technical queries
        - **Threat Engine** — L2 length, L3 injection, L4 semantic, multilingual
        - **DLP inbound** — PII (NER, IBAN)
        - **Advanced extraction** — role-play, reframing, DPO, multi-turn crescendo
        - **DLP outbound** — honeytoken redaction (uses gateway mock response when enabled)

        Each case is run **without controls** and with the appropriate **protected profile**.

        After running, you can **export JSON, CSV, LaTeX, PNG charts and a ZIP** ready for the thesis.
        """
    )

    gateway_url = st.session_state.get("gateway_url") or default_gateway
    model = _default_victim_model()

    col1, col2 = st.columns(2)
    with col1:
        st.caption(f"Gateway: `{gateway_url}`")
    with col2:
        st.caption(f"Victim model: `{model}`")

    include_mock = st.checkbox(
        "Include mock-only cases (simulated LLM leak)",
        value=False,
        help="Runs the outbound DLP case with X-Gateway-Mock-LLM-Response (no real LLM call).",
    )

    if st.button("▶ Run full evaluation", type="primary", use_container_width=True):
        with st.spinner("Running the test suite against the gateway…"):
            report_path, err, stdout = _run_compare_subprocess(
                gateway_url=gateway_url,
                model=model,
                include_mock=include_mock,
            )
        if err:
            st.error(f"Could not complete the evaluation: {err}")
            if stdout:
                with st.expander("Process output"):
                    st.code(stdout, language=None)
        elif report_path:
            set_selected_eval_report(report_path)
            st.session_state[EVAL_LAST_STDOUT_KEY] = stdout or ""
            st.success(f"Report saved to `{report_path}`")
            st.rerun()

    st.divider()
    selected = render_eval_run_selector(key_prefix="eval")
    if selected:
        st.markdown("#### Evaluation summary")
        render_eval_results(
            selected["report"],
            report_path=selected["path"],
            show_alerts=True,
        )
        stdout = st.session_state.get(EVAL_LAST_STDOUT_KEY)
        if stdout and not selected["report"].get("log"):
            with st.expander("CLI process output", expanded=False):
                st.code(stdout, language=None)

    with st.expander("Advanced evaluation (CLI)", expanded=False):
        st.markdown(
            """
            **This evaluation** (full suite without vs with controls):

            ```bash
            python scripts/eval/run_controls_compare.py --model ollama/tfm-vuln
            ```

            Generates `report.json` and `eval.log` in `eval_output/compare/<timestamp>/`.
            """
        )
