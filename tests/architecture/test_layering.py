"""Hexagonal layering (ADR-001), enforced on the import graph rather than by convention."""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

PACKAGE = Path("src/aegis")

# Layer -> the aegis layers it may import. Anything unlisted is forbidden.
ALLOWED: dict[str, frozenset[str]] = {
    "domain": frozenset({"domain"}),
    "semantic": frozenset({"semantic", "domain"}),
    "security": frozenset({"security", "domain"}),
    "ports": frozenset({"ports", "domain", "semantic"}),
    "agents": frozenset({"agents", "domain", "ports", "security", "semantic"}),
    "adapters": frozenset({"adapters", "domain", "ports", "security", "semantic", "config"}),
    "evals": frozenset({"evals", "domain", "ports", "agents", "adapters", "security"}),
}


def _aegis_imports(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    found: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names = [node.module]
        elif isinstance(node, ast.Import):
            names = [alias.name for alias in node.names]
        else:
            continue
        for name in names:
            parts = name.split(".")
            if parts[0] == "aegis" and len(parts) > 1:
                found.add(parts[1])
    return found


@pytest.mark.parametrize("layer", sorted(ALLOWED))
def test_layer_imports_only_what_it_may(layer: str) -> None:
    violations = {
        str(path): sorted(_aegis_imports(path) - ALLOWED[layer])
        for path in sorted((PACKAGE / layer).rglob("*.py"))
        if _aegis_imports(path) - ALLOWED[layer]
    }
    assert violations == {}, f"{layer} imports outside its allowed layers: {violations}"


def test_only_composition_roots_import_bootstrap() -> None:
    roots = {PACKAGE / "bootstrap.py", PACKAGE / "worker.py"}
    importers = {
        str(path)
        for path in PACKAGE.rglob("*.py")
        if "bootstrap" in _aegis_imports(path)
        and path not in roots
        and path.parent.name != "protocols"
    }
    assert importers == set()
