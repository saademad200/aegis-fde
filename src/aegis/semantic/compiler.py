from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from aegis.semantic.registry import (
    EntitySpec,
    MetricRole,
    RatioMetricSpec,
    SemanticModelCatalog,
    SimpleMetricSpec,
)

ALLOWED_STATES = frozenset(
    {
        "RECEIVED",
        "GUARDRAIL_CHECKED",
        "RETRIEVED",
        "SYNTHESIZED",
        "EVALUATED",
        "ESCALATED",
        "COMPLETED",
        "FAILED",
    }
)


@dataclass(frozen=True, slots=True)
class CompiledMetricQuery:
    metric_name: str
    sql: str
    params: dict[str, Any]


def compile_metric_sql(
    catalog: SemanticModelCatalog,
    metric_name: str,
    caller_role: MetricRole,
) -> CompiledMetricQuery:
    """Compile a governed YAML metric into parameterized, RLS-safe PostgreSQL SQL."""
    spec = catalog.get_metric(metric_name)
    if caller_role not in spec.allowed_roles:
        raise PermissionError(f"Role '{caller_role}' cannot query metric '{metric_name}'")

    if isinstance(spec, SimpleMetricSpec):
        expr, params = _build_simple_agg(catalog, spec, prefix="m")
        entity = catalog.get_entity(spec.entity)
        # S608: identifiers are regex-constrained by Pydantic at YAML parse time and
        # every value is a bound %(name)s parameter; no caller text reaches this f-string.
        sql = (
            f"SELECT COALESCE({expr}, 0) AS value "  # noqa: S608
            f"FROM {entity.table} "
            f"WHERE {entity.tenant_key} = current_setting('app.current_org_id', true)::uuid"
        )
        return CompiledMetricQuery(metric_name=spec.name, sql=sql, params=params)

    return _compile_ratio(catalog, spec)


def _lineage_source(entity: EntitySpec, column: str) -> dict[str, str]:
    return {
        "entity": entity.name,
        "table": entity.table,
        "column": column,
        "tenant_key": entity.tenant_key,
    }


def explain_metric_lineage(
    catalog: SemanticModelCatalog,
    metric_name: str,
    caller_role: MetricRole,
) -> dict[str, Any]:
    """Return a governed metric's lineage: source tables/columns and upstream metric deps.

    Pure function of the semantic catalog — no database, no runtime binding. Role-gated
    exactly like `compile_metric_sql`, so it never reveals a metric the caller cannot query.
    """
    spec = catalog.get_metric(metric_name)
    if caller_role not in spec.allowed_roles:
        raise PermissionError(f"Role '{caller_role}' cannot query metric '{metric_name}'")

    if isinstance(spec, SimpleMetricSpec):
        entity = catalog.get_entity(spec.entity)
        return {
            "metric": spec.name,
            "type": "simple",
            "description": spec.description,
            "aggregation": spec.agg,
            "depends_on": [],
            "sources": [_lineage_source(entity, spec.expr)],
            "filters": {
                "states": list(spec.filter_state_in),
                "min_confidence": spec.min_confidence,
            },
            "allowed_roles": sorted(role.value for role in spec.allowed_roles),
            "owner": spec.owner,
        }

    sources: list[dict[str, str]] = []
    for dep_name in (spec.numerator, spec.denominator):
        operand = catalog.get_metric(dep_name)
        if isinstance(operand, SimpleMetricSpec):
            source = _lineage_source(catalog.get_entity(operand.entity), operand.expr)
            if source not in sources:
                sources.append(source)
    return {
        "metric": spec.name,
        "type": "ratio",
        "description": spec.description,
        "unit": spec.unit,
        "bounds": list(spec.bounds),
        "depends_on": [spec.numerator, spec.denominator],
        "sources": sources,
        "allowed_roles": sorted(role.value for role in spec.allowed_roles),
        "owner": spec.owner,
    }


def _compile_ratio(
    catalog: SemanticModelCatalog,
    spec: RatioMetricSpec,
) -> CompiledMetricQuery:
    num = catalog.get_metric(spec.numerator)
    den = catalog.get_metric(spec.denominator)
    if not isinstance(num, SimpleMetricSpec) or not isinstance(den, SimpleMetricSpec):
        raise ValueError("Ratio metrics currently support SimpleMetricSpec operands")
    if num.entity != den.entity:
        raise ValueError("Cross-entity ratio joins must be explicitly declared")

    entity = catalog.get_entity(num.entity)
    num_expr, num_params = _build_simple_agg(catalog, num, prefix="num")
    den_expr, den_params = _build_simple_agg(catalog, den, prefix="den")
    params = {**num_params, **den_params}

    # S608: identifiers are regex-constrained by Pydantic at YAML parse time and
    # every value is a bound %(name)s parameter; no caller text reaches this f-string.
    sql = (
        f"SELECT CASE WHEN ({den_expr}) = 0 THEN 0.0 "  # noqa: S608
        f"ELSE ({num_expr})::double precision / ({den_expr})::double precision END AS value "
        f"FROM {entity.table} "
        f"WHERE {entity.tenant_key} = current_setting('app.current_org_id', true)::uuid"
    )
    return CompiledMetricQuery(metric_name=spec.name, sql=sql, params=params)


def _build_simple_agg(
    catalog: SemanticModelCatalog,
    spec: SimpleMetricSpec,
    prefix: str,
) -> tuple[str, dict[str, Any]]:
    _ = catalog.get_entity(spec.entity)
    clauses: list[str] = []
    params: dict[str, Any] = {}

    if spec.filter_state_in:
        invalid = set(spec.filter_state_in) - ALLOWED_STATES
        if invalid:
            raise ValueError(f"Invalid workflow state filter values: {sorted(invalid)}")
        key = f"{prefix}_states"
        clauses.append(f"state = ANY(%({key})s)")
        params[key] = list(spec.filter_state_in)

    if spec.min_confidence is not None:
        key = f"{prefix}_min_conf"
        clauses.append(f"confidence_score >= %({key})s")
        params[key] = spec.min_confidence

    agg_sql = f"{spec.agg.upper()}({spec.expr})"
    if clauses:
        return f"{agg_sql} FILTER (WHERE {' AND '.join(clauses)})", params
    return agg_sql, params


def evaluate_metric_in_memory(
    catalog: SemanticModelCatalog,
    metric_name: str,
    rows: list[dict[str, Any]],
    organization_id: str,
    caller_role: MetricRole = MetricRole.AGENT_READONLY,
) -> float:
    """Deterministic in-memory evaluator matching SQL semantics for fast CI golden KPI tests."""
    spec = catalog.get_metric(metric_name)
    if caller_role not in spec.allowed_roles:
        raise PermissionError(f"Role '{caller_role}' cannot query metric '{metric_name}'")

    tenant_rows = [r for r in rows if r.get("organization_id") == organization_id]

    if isinstance(spec, SimpleMetricSpec):
        filtered = _filter_rows(tenant_rows, spec)
        if spec.agg == "count":
            return float(len(filtered))
        vals = [float(r[spec.expr]) for r in filtered if r.get(spec.expr) is not None]
        if not vals:
            return 0.0
        if spec.agg == "sum":
            return sum(vals)
        if spec.agg == "avg":
            return sum(vals) / len(vals)
        if spec.agg == "min":
            return min(vals)
        return max(vals)

    num_val = evaluate_metric_in_memory(catalog, spec.numerator, rows, organization_id, caller_role)
    den_val = evaluate_metric_in_memory(
        catalog, spec.denominator, rows, organization_id, caller_role
    )
    if den_val == 0.0:
        return 0.0
    result = num_val / den_val
    low, high = spec.bounds
    if not (low <= result <= high):
        raise ValueError(
            f"Metric '{spec.name}' value {result} violated declared bounds [{low}, {high}]"
        )
    return round(result, 6)


def _filter_rows(rows: list[dict[str, Any]], spec: SimpleMetricSpec) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in rows:
        if spec.filter_state_in and row.get("state") not in spec.filter_state_in:
            continue
        if spec.min_confidence is not None:
            score = row.get("confidence_score")
            if score is None or float(score) < spec.min_confidence:
                continue
        out.append(row)
    return out
