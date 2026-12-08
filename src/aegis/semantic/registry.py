from __future__ import annotations

from collections import deque
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class MetricRole(StrEnum):
    ANALYST = "analyst"
    ADMIN = "admin"
    AGENT_READONLY = "agent_readonly"


class EntitySpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    table: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    primary_key: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    tenant_key: Literal["organization_id"]


class DimensionSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    entity: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    column: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    type: Literal["categorical", "time_day"]


class SimpleMetricSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    description: str = Field(min_length=10, max_length=240)
    type: Literal["simple"]
    entity: str = Field(pattern=r"^[a-z][a-z0-9_]*$")
    agg: Literal["count", "sum", "avg", "min", "max"]
    expr: str = Field(pattern=r"^[a-z_][a-z0-9_]*$")
    filter_state_in: tuple[str, ...] = ()
    min_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    allowed_roles: frozenset[MetricRole]
    owner: str = Field(min_length=5)


class RatioMetricSpec(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    description: str = Field(min_length=10, max_length=240)
    type: Literal["ratio"]
    numerator: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    denominator: str = Field(pattern=r"^[a-z][a-z0-9_]{2,63}$")
    unit: Literal["percentage", "ratio", "usd", "ms"]
    bounds: tuple[float, float]
    allowed_roles: frozenset[MetricRole]
    owner: str = Field(min_length=5)

    @model_validator(mode="after")
    def validate_bounds(self) -> RatioMetricSpec:
        if self.bounds[0] > self.bounds[1]:
            raise ValueError("Metric bounds lower limit must be <= upper limit")
        return self


MetricSpec = Annotated[SimpleMetricSpec | RatioMetricSpec, Field(discriminator="type")]


class SemanticModelCatalog(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    version: str
    domain: str
    entities: tuple[EntitySpec, ...]
    dimensions: tuple[DimensionSpec, ...] = ()
    metrics: tuple[MetricSpec, ...]

    @model_validator(mode="after")
    def validate_integrity_and_dag(self) -> SemanticModelCatalog:
        entity_names = {e.name for e in self.entities}
        if len(entity_names) != len(self.entities):
            raise ValueError("Duplicate entity names detected")

        for dim in self.dimensions:
            if dim.entity not in entity_names:
                raise ValueError(f"Dimension '{dim.name}' references unknown entity '{dim.entity}'")

        metric_map: dict[str, MetricSpec] = {}
        for metric in self.metrics:
            if metric.name in metric_map:
                raise ValueError(f"Duplicate metric name '{metric.name}'")
            metric_map[metric.name] = metric

        # Build dependency graph & verify acyclicity via Kahn's topological sort O(V + E)
        in_degree: dict[str, int] = {name: 0 for name in metric_map}
        adjacency: dict[str, list[str]] = {name: [] for name in metric_map}

        for metric in self.metrics:
            if isinstance(metric, SimpleMetricSpec):
                if metric.entity not in entity_names:
                    raise ValueError(
                        f"Metric '{metric.name}' references unknown entity '{metric.entity}'"
                    )
            else:
                for dep in (metric.numerator, metric.denominator):
                    if dep not in metric_map:
                        raise ValueError(
                            f"Ratio metric '{metric.name}' references undefined metric '{dep}'"
                        )
                    adjacency[dep].append(metric.name)
                    in_degree[metric.name] += 1

        queue: deque[str] = deque(name for name, deg in in_degree.items() if deg == 0)
        visited = 0
        while queue:
            node = queue.popleft()
            visited += 1
            for nxt in adjacency[node]:
                in_degree[nxt] -= 1
                if in_degree[nxt] == 0:
                    queue.append(nxt)

        if visited != len(metric_map):
            raise ValueError("Cyclic dependency detected in semantic metric catalog")
        return self

    def get_metric(self, name: str) -> MetricSpec:
        for m in self.metrics:
            if m.name == name:
                return m
        raise KeyError(f"Unknown governed metric: {name}")

    def get_entity(self, name: str) -> EntitySpec:
        for e in self.entities:
            if e.name == name:
                return e
        raise KeyError(f"Unknown entity: {name}")


def load_semantic_catalog(path: Path) -> SemanticModelCatalog:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    return SemanticModelCatalog.model_validate(raw)
