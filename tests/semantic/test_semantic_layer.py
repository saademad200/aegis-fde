from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegis.semantic.compiler import compile_metric_sql, evaluate_metric_in_memory
from aegis.semantic.registry import MetricRole, SemanticModelCatalog, load_semantic_catalog

METRICS_PATH = Path("config/semantic/metrics.yaml")
GOLDEN_PATH = Path("tests/semantic/golden_kpis.json")


def test_production_yaml_catalog_loads_and_passes_integrity() -> None:
    catalog = load_semantic_catalog(METRICS_PATH)
    assert catalog.domain == "enterprise_ai_ops_governance"
    assert len(catalog.metrics) >= 6


def test_semantic_catalog_rejects_cyclic_ratio_metrics() -> None:
    bad_payload = {
        "version": "1.0",
        "domain": "cyclic_test",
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
                "name": "metric_a",
                "description": "Cyclic ratio metric A depending on B.",
                "type": "ratio",
                "numerator": "metric_b",
                "denominator": "metric_b",
                "unit": "ratio",
                "bounds": [0.0, 1.0],
                "allowed_roles": ["analyst"],
                "owner": "ops@company.com",
            },
            {
                "name": "metric_b",
                "description": "Cyclic ratio metric B depending on A.",
                "type": "ratio",
                "numerator": "metric_a",
                "denominator": "metric_a",
                "unit": "ratio",
                "bounds": [0.0, 1.0],
                "allowed_roles": ["analyst"],
                "owner": "ops@company.com",
            },
        ],
    }
    with pytest.raises(ValidationError, match="Cyclic dependency"):
        SemanticModelCatalog.model_validate(bad_payload)


def test_compiled_sql_enforces_tenant_rls_and_parameterization() -> None:
    catalog = load_semantic_catalog(METRICS_PATH)
    compiled = compile_metric_sql(catalog, "grounded_completion_rate", MetricRole.AGENT_READONLY)
    assert "current_setting('app.current_org_id', true)::uuid" in compiled.sql
    assert "%(num_states)s" in compiled.sql
    assert compiled.params["num_min_conf"] == 0.85


def test_golden_kpi_regression_and_tenant_isolation() -> None:
    catalog = load_semantic_catalog(METRICS_PATH)
    golden = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))

    def row(run_id: str, state: str, confidence: float, latency_ms: int) -> dict[str, object]:
        return {
            "organization_id": "org_alpha",
            "id": run_id,
            "state": state,
            "confidence_score": confidence,
            "latency_ms": latency_ms,
        }

    fixture_rows = [
        row("1", "COMPLETED", 0.95, 200),
        row("2", "COMPLETED", 0.90, 240),
        row("3", "COMPLETED", 0.85, 220),
        row("4", "ESCALATED", 0.40, 180),
        row("5", "FAILED", 0.10, 999),
    ]

    for org_id, expected_map in golden.items():
        for metric_name, expected_val in expected_map.items():
            actual = evaluate_metric_in_memory(catalog, metric_name, fixture_rows, org_id)
            assert actual == pytest.approx(expected_val), f"{org_id}.{metric_name} drift detected"
