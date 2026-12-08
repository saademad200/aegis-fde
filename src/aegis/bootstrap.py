from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from aegis.adapters.fake_adapters import DeterministicFakeLLM, InMemoryHybridRetriever
from aegis.adapters.gemini_ollama import OllamaLLMAdapter
from aegis.config import Settings
from aegis.domain.algorithms import TenantTokenBucket
from aegis.ports.interfaces import HybridRetriever, LLMProvider
from aegis.protocols.mcp_server import ReadOnlyMCPGateway
from aegis.semantic.registry import SemanticModelCatalog, load_semantic_catalog


@dataclass(frozen=True, slots=True)
class Container:
    settings: Settings
    catalog: SemanticModelCatalog
    retriever: HybridRetriever
    llm: LLMProvider
    rate_limiter: TenantTokenBucket
    mcp_gateway: ReadOnlyMCPGateway


def build_container(
    settings: Settings | None = None,
    semantic_path: Path = Path("config/semantic/metrics.yaml"),
) -> Container:
    """Explicit zero-framework composition root."""
    cfg = settings or Settings()
    catalog = load_semantic_catalog(semantic_path)
    retriever: HybridRetriever = InMemoryHybridRetriever()

    llm: LLMProvider
    if cfg.llm_provider == "ollama":
        llm = OllamaLLMAdapter(base_url=cfg.ollama_base_url, model=cfg.ollama_model)
    else:
        llm = DeterministicFakeLLM()

    limiter = TenantTokenBucket(
        rate_per_second=cfg.max_rpm / 60.0,
        burst_capacity=float(cfg.max_rpm),
    )
    mcp_gateway = ReadOnlyMCPGateway(catalog=catalog)
    return Container(
        settings=cfg,
        catalog=catalog,
        retriever=retriever,
        llm=llm,
        rate_limiter=limiter,
        mcp_gateway=mcp_gateway,
    )
