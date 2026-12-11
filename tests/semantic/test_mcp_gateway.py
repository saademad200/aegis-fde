from __future__ import annotations

from pathlib import Path

import pytest

from aegis.agents.manifests import METRIC_ANALYST_AGENT
from aegis.protocols.mcp_server import ReadOnlyMCPGateway
from aegis.semantic.compiler import explain_metric_lineage
from aegis.semantic.registry import MetricRole, SemanticModelCatalog, load_semantic_catalog

METRICS_PATH = Path("config/semantic/metrics.yaml")


@pytest.fixture
def gateway() -> ReadOnlyMCPGateway:
    return ReadOnlyMCPGateway(catalog=load_semantic_catalog(METRICS_PATH))


def test_list_tools_matches_the_manifest_exactly(gateway: ReadOnlyMCPGateway) -> None:
    assert gateway.list_tools() == sorted(METRIC_ANALYST_AGENT.tools)


def test_every_advertised_tool_is_invokable(gateway: ReadOnlyMCPGateway) -> None:
    """The core contract: list_tools() and invoke_readonly_tool() agree 100% — no stubs."""
    for tool in gateway.list_tools():
        arguments = {} if tool == "list_governed_metrics" else {"metric_name": "total_runs"}
        result = gateway.invoke_readonly_tool(tool, arguments)
        assert isinstance(result, dict) and result


def test_unknown_tool_is_rejected(gateway: ReadOnlyMCPGateway) -> None:
    with pytest.raises(PermissionError):
        gateway.invoke_readonly_tool("run_governed_metric", {"metric_name": "total_runs"})


def test_list_governed_metrics_reports_the_domain(gateway: ReadOnlyMCPGateway) -> None:
    result = gateway.invoke_readonly_tool("list_governed_metrics", {})
    assert result["domain"] == "enterprise_ai_ops_governance"
    assert any(m["name"] == "total_runs" for m in result["metrics"])


def test_compile_metric_query_returns_parameterized_sql(gateway: ReadOnlyMCPGateway) -> None:
    result = gateway.invoke_readonly_tool("compile_metric_query", {"metric_name": "total_runs"})
    assert result["metric_name"] == "total_runs"
    assert "current_setting('app.current_org_id'" in result["sql"]


def test_lineage_of_a_simple_metric(gateway: ReadOnlyMCPGateway) -> None:
    result = gateway.invoke_readonly_tool("explain_metric_lineage", {"metric_name": "total_runs"})
    assert result["type"] == "simple"
    assert result["depends_on"] == []
    assert result["sources"] == [
        {
            "entity": "workflow_run",
            "table": "workflow_runs",
            "column": "id",
            "tenant_key": "organization_id",
        }
    ]


def test_lineage_of_a_ratio_metric_lists_dependencies() -> None:
    catalog = load_semantic_catalog(METRICS_PATH)
    lineage = explain_metric_lineage(catalog, "grounded_completion_rate", MetricRole.AGENT_READONLY)
    assert lineage["type"] == "ratio"
    assert lineage["depends_on"] == ["grounded_completed_runs", "total_runs"]
    assert all(src["table"] == "workflow_runs" for src in lineage["sources"])


def test_lineage_is_role_gated() -> None:
    catalog = SemanticModelCatalog.model_validate(
        {
            "version": "1.0",
            "domain": "role_gate_test",
            "entities": [
                {
                    "name": "workflow_run",
                    "table": "workflow_runs",
                    "primary_key": "id",
                    "tenant_key": "organization_id",
                }
            ],
            "metrics": [
                {
                    "name": "admin_only_runs",
                    "description": "Admin-restricted count for the role-gate test.",
                    "type": "simple",
                    "entity": "workflow_run",
                    "agg": "count",
                    "expr": "id",
                    "allowed_roles": ["admin"],
                    "owner": "platform-team",
                }
            ],
        }
    )
    with pytest.raises(PermissionError):
        explain_metric_lineage(catalog, "admin_only_runs", MetricRole.AGENT_READONLY)
