from __future__ import annotations

import os

import pytest


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Auto-mark tests/integration and skip opt-in suites whose infrastructure is absent."""
    has_db = bool(os.environ.get("AEGIS_TEST_ADMIN_DATABASE_URL"))
    live = os.environ.get("AEGIS_EVAL_LIVE") == "1"
    skip_db = pytest.mark.skip(reason="set AEGIS_TEST_ADMIN_DATABASE_URL to run integration tests")
    skip_live = pytest.mark.skip(reason="set AEGIS_EVAL_LIVE=1 with local Ollama running")
    for item in items:
        if "/integration/" in str(item.path).replace("\\", "/"):
            item.add_marker(pytest.mark.integration)
        if item.get_closest_marker("integration") and not has_db:
            item.add_marker(skip_db)
        if item.get_closest_marker("live_llm") and not live:
            item.add_marker(skip_live)
