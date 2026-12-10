"""ADR-013 read-only boundary, enforced on the import graph.

Compliance code turns third-party advisory text into evidence. It must never hand that text
to a model or retriever (prompt-injection surface), and only the feed adapter may open
network connections, so nothing in this feature can scan, probe or fuzz a system.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = Path("src/aegis")
COMPLIANCE_MODULES = sorted(
    [
        *(PACKAGE / "domain" / "compliance").glob("*.py"),
        PACKAGE / "agents" / "compliance_compiler.py",
        PACKAGE / "agents" / "compliance_refresh.py",
        PACKAGE / "adapters" / "advisory_feeds.py",
        PACKAGE / "adapters" / "compliance_store.py",
        PACKAGE / "security" / "dossier_signing.py",
        PACKAGE / "protocols" / "compliance_api.py",
        PACKAGE / "protocols" / "compliance_console.py",
    ]
)
NETWORK_ADAPTER = PACKAGE / "adapters" / "advisory_feeds.py"
MODEL_MODULES = {
    "aegis.adapters.gemini_adapter",
    "aegis.adapters.gemini_ollama",
    "aegis.agents.triage_workflow",
}
MODEL_NAMES = {"LLMProvider", "EmbeddingProvider", "HybridRetriever"}
NETWORK_MODULES = {"httpx", "socket", "requests", "urllib.request", "aiohttp", "http.client"}
PROCESS_MODULES = {"subprocess", "os", "ctypes", "multiprocessing", "pty"}


def _imports(path: Path) -> tuple[set[str], set[str]]:
    modules: set[str] = set()
    names: set[str] = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
            names.update(alias.name for alias in node.names)
    return modules, names


def test_the_module_list_is_complete() -> None:
    assert len(COMPLIANCE_MODULES) >= 13
    assert all(path.is_file() for path in COMPLIANCE_MODULES)


@pytest.mark.parametrize("path", COMPLIANCE_MODULES, ids=lambda p: p.name)
def test_compliance_code_never_reaches_a_model(path: Path) -> None:
    modules, names = _imports(path)
    assert not modules & MODEL_MODULES
    assert not names & MODEL_NAMES


@pytest.mark.parametrize("path", COMPLIANCE_MODULES, ids=lambda p: p.name)
def test_only_the_feed_adapter_touches_the_network_and_nothing_spawns_processes(
    path: Path,
) -> None:
    modules, _ = _imports(path)
    roots = modules | {m.split(".")[0] for m in modules}
    assert not roots & PROCESS_MODULES
    if path != NETWORK_ADAPTER:
        assert not roots & NETWORK_MODULES, f"{path} must not open connections"
