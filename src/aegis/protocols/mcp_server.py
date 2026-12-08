from __future__ import annotations

from typing import Any

from aegis.agents.manifests import DOCUMENT_TRIAGE_AGENT, METRIC_ANALYST_AGENT
from aegis.semantic.compiler import compile_metric_sql
from aegis.semantic.registry import MetricRole, SemanticModelCatalog


class ReadOnlyMCPGateway:
    """Read-only MCP tool router enforcing strict <10 tool scoping and zero mutations."""

    def __init__(self, catalog: SemanticModelCatalog) -> None:
        self._catalog = catalog
        self._allowed_tools = frozenset(METRIC_ANALYST_AGENT.tools) | frozenset(
            DOCUMENT_TRIAGE_AGENT.tools
        )

    def list_tools(self) -> list[str]:
        return sorted(self._allowed_tools)

    def invoke_readonly_tool(self, tool_name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if tool_name not in self._allowed_tools:
            raise PermissionError(f"Tool '{tool_name}' is not permitted on read-only MCP surface")

        if tool_name == "list_governed_metrics":
            return {
                "domain": self._catalog.domain,
                "metrics": [
                    {"name": m.name, "type": m.type, "description": m.description}
                    for m in self._catalog.metrics
                ],
            }

        if tool_name == "compile_metric_query":
            metric_name = str(arguments["metric_name"])
            compiled = compile_metric_sql(self._catalog, metric_name, MetricRole.AGENT_READONLY)
            return {
                "metric_name": compiled.metric_name,
                "sql": compiled.sql,
                "params": compiled.params,
            }

        raise NotImplementedError(f"Tool '{tool_name}' requires DB/retriever runtime binding")
