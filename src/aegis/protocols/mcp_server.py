from __future__ import annotations

from typing import Any

from aegis.agents.manifests import METRIC_ANALYST_AGENT
from aegis.semantic.compiler import compile_metric_sql, explain_metric_lineage
from aegis.semantic.registry import MetricRole, SemanticModelCatalog


class ReadOnlyMCPGateway:
    """Read-only MCP tool router for the governed-metric surface (ADR-007).

    Serves exactly ``METRIC_ANALYST_AGENT``'s catalog-only tools — metric discovery, SQL
    compilation, and lineage. Every tool returned by :meth:`list_tools` is invokable here:
    there is no runtime (DB/retriever) binding and no state mutation. The document-triage and
    action-escalation agents declared in ``manifests.py`` are delivered by other transports
    (the authenticated REST triage pipeline and approval-gated REST/A2A), not by this gateway.
    """

    def __init__(self, catalog: SemanticModelCatalog) -> None:
        self._catalog = catalog
        self._allowed_tools = frozenset(METRIC_ANALYST_AGENT.tools)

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
            compiled = compile_metric_sql(
                self._catalog, str(arguments["metric_name"]), MetricRole.AGENT_READONLY
            )
            return {
                "metric_name": compiled.metric_name,
                "sql": compiled.sql,
                "params": compiled.params,
            }

        if tool_name == "explain_metric_lineage":
            return explain_metric_lineage(
                self._catalog, str(arguments["metric_name"]), MetricRole.AGENT_READONLY
            )

        # Unreachable: the allowed set above equals the handlers here, and
        # tests/semantic/test_mcp_gateway.py asserts that invariant. This guard only fires if
        # a tool is added to the manifest without a handler, and fails loudly instead of lying.
        raise PermissionError(f"Tool '{tool_name}' has no read-only handler")
