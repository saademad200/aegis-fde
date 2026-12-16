"""The quick start's checks, run for real, and the serverless demo entry point.

`scripts/quickstart.py` starts the API on localhost and sends signed HTTP requests, so this
test exercises the same path a first-time user runs. `api/index.py` is what a serverless
platform imports; a merge redeploys it, so it must keep importing and serving /health.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from types import ModuleType

from fastapi.testclient import TestClient

REPO = Path(__file__).resolve().parents[2]


def _load(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


async def test_quickstart_in_memory_passes_every_check() -> None:
    quickstart = _load("quickstart", REPO / "scripts" / "quickstart.py")
    lines: list[str] = []
    report = quickstart.Report(write=lines.append)
    code = await quickstart.run(quickstart.Options(), report)
    output = " ".join("\n".join(lines).split())  # the report wraps long lines
    assert code == 0, output
    assert report.failed == []
    assert report.passed == 8
    assert "15 minutes" in output and "1 hour" in output
    assert "No model wrote this answer; it quotes the best-matching passage" in output
    assert "word matching, not meaning" in output
    # Offline, the score is term coverage; the output must not present it as confidence.
    assert "term coverage 1.00 (a heuristic, not a probability)" in output
    assert "confidence 1.00" not in output
    assert "a paraphrased attack passes it" in output
    assert "404 Not Found" in output and "401 Unauthorized" in output


async def test_quickstart_answers_questions_about_your_own_folder(tmp_path: Path) -> None:
    quickstart = _load("quickstart", REPO / "scripts" / "quickstart.py")
    (tmp_path / "leave.md").write_text(
        "# Leave policy\n\nNew staff get 25 vacation days a year.\n", encoding="utf-8"
    )
    lines: list[str] = []
    options = quickstart.Options(docs=tmp_path, ask=("How many vacation days do new staff get?",))
    code = await quickstart.run(options, quickstart.Report(write=lines.append))
    output = " ".join("\n".join(lines).split())  # the report wraps long lines
    assert code == 0, output
    assert "your-docs" in output
    assert "New staff get 25 vacation days a year." in output


def test_serverless_entry_imports_and_serves_health() -> None:
    index = _load("serverless_index", REPO / "api" / "index.py")
    with TestClient(index.app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["storage"] == "memory"
