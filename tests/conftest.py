"""Shared fixtures: isolated DB and Spacy NER stub."""

from __future__ import annotations

from pathlib import Path

import pytest

from app.core import database as db_module
from app.security import dlp_engine


def _fake_ner_spans(text: str, labels=None):
    """
    Deterministic NER for unit tests without loading ``en_core_web_sm``.

    Replicates ``PERSON`` detection for the names used in the test cases.
    """
    names = ("John Smith", "Maria Garcia", "Jane Doe")
    spans = []
    for name in names:
        start = 0
        while True:
            idx = text.find(name, start)
            if idx < 0:
                break
            spans.append(dlp_engine._Span(idx, idx + len(name), "PERSON", name))
            start = idx + len(name)
    return spans


@pytest.fixture()
def metrics_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """Temporary SQLite; ``get_db_path`` points to the test file."""
    db_file = tmp_path / "metrics.db"

    def _path() -> Path:
        return db_file

    monkeypatch.setattr(db_module, "get_db_path", _path)
    db_module.init_db(db_file)
    return db_file


@pytest.fixture(autouse=True)
def _stub_spacy_ner(monkeypatch, request):
    """
    Replace Spacy with a simulated NER except in tests marked ``spacy_integration``.
    """
    if request.node.get_closest_marker("spacy_integration"):
        return
    monkeypatch.setattr(dlp_engine, "_find_ner_spans", _fake_ner_spans)
