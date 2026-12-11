from __future__ import annotations

from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from aegis.bootstrap import Container, build_container
from aegis.config import Settings
from aegis.protocols.rest_api import create_app


@pytest.fixture
def container() -> Container:
    return build_container(Settings(_env_file=None, storage_backend="memory"))  # type: ignore[call-arg]


@pytest.fixture
def client(container: Container) -> Iterator[TestClient]:
    with TestClient(create_app(container)) as test_client:
        yield test_client


def test_tools_endpoint_lists_only_invokable_tools(client: TestClient) -> None:
    resp = client.get("/api/v1/mcp/tools")
    assert resp.status_code == 200
    tools = resp.json()["tools"]
    assert tools == [
        "compile_metric_query",
        "explain_metric_lineage",
        "list_governed_metrics",
    ]


def test_every_listed_tool_is_invokable_over_http(client: TestClient) -> None:
    for tool in client.get("/api/v1/mcp/tools").json()["tools"]:
        args = {} if tool == "list_governed_metrics" else {"metric_name": "total_runs"}
        resp = client.post(f"/api/v1/mcp/tools/{tool}", json={"arguments": args})
        assert resp.status_code == 200, (tool, resp.text)
        assert isinstance(resp.json(), dict)


def test_lineage_tool_over_http(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/mcp/tools/explain_metric_lineage",
        json={"arguments": {"metric_name": "grounded_completion_rate"}},
    )
    assert resp.status_code == 200
    assert resp.json()["depends_on"] == ["grounded_completed_runs", "total_runs"]


def test_disallowed_tool_is_403(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/mcp/tools/run_governed_metric",
        json={"arguments": {"metric_name": "total_runs"}},
    )
    assert resp.status_code == 403


def test_unknown_metric_is_404(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/mcp/tools/compile_metric_query",
        json={"arguments": {"metric_name": "no_such_metric"}},
    )
    assert resp.status_code == 404
