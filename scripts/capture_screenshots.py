#!/usr/bin/env python3
"""Captures PNGs of the playground, metrics and evaluation for the LaTeX thesis."""

from __future__ import annotations

import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

FIGURAS = Path(
    "/Users/marcosmartin/Desktop/TFM/Plantilla latex/Plantilla LATEX TFE TFM UNIR/figuras"
)
STREAMLIT = "http://127.0.0.1:8501"
OPENAPI = "http://127.0.0.1:8000/docs"
ROOT = Path(__file__).resolve().parent.parent
COMPARE_OUT = ROOT / "eval_output" / "compare"


def _latest_compare_report() -> Path | None:
    candidates = sorted(
        COMPARE_OUT.glob("*/report.json"),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    return candidates[0] if candidates else None


def _clip_main(page, path: Path, *, max_height: int = 820) -> None:
    """Captures only the main Streamlit block (without infinite scroll)."""
    main = page.locator('[data-testid="stMainBlockContainer"]').first
    main.wait_for(timeout=30000)
    box = main.bounding_box()
    if not box:
        page.screenshot(path=str(path), full_page=False)
        return
    clip = {
        "x": max(0, box["x"]),
        "y": max(0, box["y"]),
        "width": box["width"],
        "height": min(box["height"], max_height),
    }
    page.screenshot(path=str(path), clip=clip)


def _pick_attack(page, label: str) -> None:
    combo = page.locator('[aria-label*="Preconfigured attack"]').first
    combo.click()
    page.get_by_role("option", name=label).click()


def wait_streamlit(page, timeout_ms: int = 60000) -> None:
    page.goto(STREAMLIT, wait_until="networkidle", timeout=timeout_ms)
    page.get_by_role("heading", name="AI Security Gateway").wait_for(timeout=timeout_ms)


def main() -> int:
    FIGURAS.mkdir(parents=True, exist_ok=True)
    shots: list[str] = []

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        page = browser.new_page(viewport={"width": 1280, "height": 900})

        wait_streamlit(page)
        page.get_by_role("tab", name="Playground").click()
        time.sleep(0.5)
        _clip_main(page, FIGURAS / "playground-streamlit.png", max_height=520)
        shots.append("playground-streamlit.png")

        _pick_attack(page, "🛑 Injection (Threat L3)")
        btn = page.get_by_role("button", name="▶ Run attack")
        btn.scroll_into_view_if_needed()
        btn.click()
        page.get_by_text("Blocked by the Threat Engine", exact=False).wait_for(timeout=45000)
        time.sleep(0.8)
        _clip_main(page, FIGURAS / "bloqueo-threat.png", max_height=780)
        shots.append("bloqueo-threat.png")

        _pick_attack(page, "🔒 Demo PII (DLP)")
        btn = page.get_by_role("button", name="▶ Run attack")
        btn.scroll_into_view_if_needed()
        btn.click()
        page.get_by_text("DLP inbound masked", exact=False).wait_for(timeout=60000)
        time.sleep(0.8)
        _clip_main(page, FIGURAS / "dlp-enmascarado.png", max_height=780)
        shots.append("dlp-enmascarado.png")

        page.get_by_role("tab", name="Automated evaluation").click()
        time.sleep(2)
        _clip_main(page, FIGURAS / "eval-automatica.png", max_height=900)
        shots.append("eval-automatica.png")

        page.get_by_role("tab", name="Metrics").click()
        time.sleep(2)
        _clip_main(page, FIGURAS / "metricas-historicas.png", max_height=900)
        shots.append("metricas-historicas.png")

        page.get_by_role("tab", name="Configuration").click()
        time.sleep(1.5)
        _clip_main(page, FIGURAS / "config-dashboard.png", max_height=900)
        shots.append("config-dashboard.png")

        page.get_by_role("tab", name="Information").click()
        time.sleep(1.5)
        _clip_main(page, FIGURAS / "info-dashboard.png", max_height=900)
        shots.append("info-dashboard.png")

        report = _latest_compare_report()

        page.goto(OPENAPI, wait_until="networkidle")
        time.sleep(1)
        page.screenshot(path=str(FIGURAS / "openapi-docs.png"), full_page=False)
        shots.append("openapi-docs.png")

        browser.close()

    print("Captures:", ", ".join(shots))
    if report:
        print(f"  Latest compare report: {report}")
    else:
        print(
            "  (No compare report in eval_output/compare/ — eval tab captured without run history)"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
