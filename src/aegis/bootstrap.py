"""Explicit zero-framework composition root: the only module that knows concrete adapters."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Final

import httpx

from aegis.adapters.advisory_feeds import OsvKevAdvisoryFeed, UnavailableAdvisoryFeed
from aegis.adapters.compliance_store import (
    InMemoryComplianceRepository,
    PostgresComplianceRepository,
)
from aegis.adapters.extractive_answerer import EXTRACTIVE_MODEL_ID, ExtractiveAnswerer
from aegis.adapters.fake_adapters import (
    FAKE_MODEL_ID,
    DeterministicFakeLLM,
    HashingFakeEmbedder,
    InMemoryTriageStore,
)
from aegis.adapters.gemini_adapter import GeminiEmbeddingAdapter, GeminiLLMAdapter
from aegis.adapters.gemini_ollama import OllamaEmbeddingAdapter, OllamaLLMAdapter
from aegis.adapters.memory_documents import InMemoryDocumentIndex
from aegis.adapters.postgres_store import (
    PostgresDocumentStore,
    PostgresHybridRetriever,
    PostgresTenantKeyRegistry,
    PostgresTriageStore,
    create_pool,
    verify_database,
)
from aegis.adapters.tenant_keys import CachedTenantKeyRegistry, InMemoryTenantKeyRegistry
from aegis.agents.compliance_compiler import ComplianceCompiler
from aegis.agents.compliance_refresh import ComplianceRefresher
from aegis.agents.ingest import DocumentIngestor
from aegis.agents.triage_workflow import TriageWorkflow, grounding_threshold_from_catalog
from aegis.config import Settings
from aegis.domain.algorithms import TenantTokenBucket
from aegis.domain.errors import ConfigurationError
from aegis.ports.interfaces import (
    AdvisoryFeed,
    ComplianceRepository,
    DocumentStore,
    EmbeddingProvider,
    HybridRetriever,
    LLMProvider,
    TenantKeyRegistry,
    TriageStore,
)
from aegis.protocols.a2a_card import AgentCard
from aegis.protocols.mcp_server import ReadOnlyMCPGateway
from aegis.security.jws import Ed25519Signer, Jwks, build_jwks
from aegis.semantic.registry import SemanticModelCatalog, load_semantic_catalog

DEFAULT_SEMANTIC_PATH: Final = Path("config/semantic/metrics.yaml")
HASHING_EMBEDDER_ID: Final = "hashing-v1"


@dataclass(frozen=True, slots=True)
class Container:
    settings: Settings
    catalog: SemanticModelCatalog
    retriever: HybridRetriever
    llm: LLMProvider
    embedder: EmbeddingProvider
    store: TriageStore
    documents: DocumentStore
    ingestor: DocumentIngestor
    tenant_keys: TenantKeyRegistry
    workflow: TriageWorkflow
    rate_limiter: TenantTokenBucket
    mcp_gateway: ReadOnlyMCPGateway
    agent_card: AgentCard
    a2a_jwks: Jwks
    compliance_repo: ComplianceRepository
    compliance: ComplianceCompiler
    compliance_rate_limiter: TenantTokenBucket
    compliance_refresher: ComplianceRefresher | None  # None: re-checks are off
    dossier_signer: Ed25519Signer | None  # None: dossiers served unsigned


def _provider_bucket(cfg: Settings) -> TenantTokenBucket:
    return TenantTokenBucket(rate_per_second=cfg.max_rpm / 60.0, burst_capacity=float(cfg.max_rpm))


def build_llm(
    cfg: Settings, client: httpx.AsyncClient | None, bucket: TenantTokenBucket
) -> LLMProvider:
    if cfg.llm_provider == "fake":
        return DeterministicFakeLLM()
    if cfg.llm_provider == "extractive":
        return ExtractiveAnswerer()
    if client is None:
        raise ConfigurationError(f"llm_provider={cfg.llm_provider!r} needs an HTTP client")
    if cfg.llm_provider == "ollama":
        return OllamaLLMAdapter(client, base_url=cfg.ollama_base_url, model=cfg.ollama_model)
    return GeminiLLMAdapter(
        client,
        api_key=cfg.gemini_api_key.get_secret_value(),
        model=cfg.gemini_model,
        key_bucket=bucket,
    )


def build_embedder(
    cfg: Settings, client: httpx.AsyncClient | None, bucket: TenantTokenBucket
) -> EmbeddingProvider:
    if cfg.embedding_provider == "fake":
        return HashingFakeEmbedder()
    if client is None:
        raise ConfigurationError(
            f"embedding_provider={cfg.embedding_provider!r} needs an HTTP client"
        )
    if cfg.embedding_provider == "ollama":
        return OllamaEmbeddingAdapter(
            client, base_url=cfg.ollama_base_url, model=cfg.ollama_embed_model
        )
    return GeminiEmbeddingAdapter(
        client,
        api_key=cfg.gemini_api_key.get_secret_value(),
        model=cfg.gemini_embed_model,
        key_bucket=bucket,
    )


def _model_id(cfg: Settings) -> str:
    return {
        "fake": FAKE_MODEL_ID,
        "extractive": EXTRACTIVE_MODEL_ID,
        "ollama": cfg.ollama_model,
        "gemini": cfg.gemini_model,
    }[cfg.llm_provider]


def embedding_model_id(cfg: Settings) -> str:
    """Provenance stored with every document; a change re-embeds on the next ingest."""
    model = {
        "fake": HASHING_EMBEDDER_ID,
        "ollama": cfg.ollama_embed_model,
        "gemini": cfg.gemini_embed_model,
    }[cfg.embedding_provider]
    return f"{cfg.embedding_provider}:{model}"


AGENT_CAPABILITIES: Final = ("hybrid_rag_triage", "semantic_kpi_query", "approval_gated_escalation")


def build_agent_card(cfg: Settings) -> AgentCard:
    """Signed once at startup: the card is static, so serving it costs no crypto (ADR-012)."""
    return AgentCard(
        agent_id=cfg.a2a_agent_id,
        organization_domain=cfg.a2a_organization_domain,
        capabilities=AGENT_CAPABILITIES,
    ).sign(cfg.a2a_signer())


def assemble(
    cfg: Settings,
    catalog: SemanticModelCatalog,
    *,
    retriever: HybridRetriever,
    store: TriageStore,
    documents: DocumentStore,
    llm: LLMProvider,
    embedder: EmbeddingProvider,
    tenant_keys: TenantKeyRegistry,
    advisories: AdvisoryFeed,
    compliance_repo: ComplianceRepository,
) -> Container:
    compiler = ComplianceCompiler(advisories, compliance_repo)
    workflow = TriageWorkflow(
        retriever,
        llm,
        grounding_min_confidence=grounding_threshold_from_catalog(catalog),
        model_id=_model_id(cfg),
    )
    intake = TenantTokenBucket(
        rate_per_second=cfg.intake_rpm_per_tenant / 60.0,
        burst_capacity=float(cfg.intake_rpm_per_tenant),
    )
    return Container(
        settings=cfg,
        catalog=catalog,
        retriever=retriever,
        llm=llm,
        embedder=embedder,
        store=store,
        documents=documents,
        ingestor=DocumentIngestor(documents, embedder, embedding_model=embedding_model_id(cfg)),
        tenant_keys=tenant_keys,
        workflow=workflow,
        rate_limiter=intake,
        mcp_gateway=ReadOnlyMCPGateway(catalog=catalog),
        agent_card=build_agent_card(cfg),
        a2a_jwks=build_jwks(cfg.a2a_signer().jwk, cfg.a2a_retired_jwks()),
        compliance_repo=compliance_repo,
        compliance=compiler,
        compliance_refresher=build_compliance_refresher(cfg, compiler, compliance_repo),
        dossier_signer=cfg.dossier_signer(),
        compliance_rate_limiter=TenantTokenBucket(
            rate_per_second=cfg.compliance_rpm_per_tenant / 60.0,
            burst_capacity=float(cfg.compliance_rpm_per_tenant),
        ),
    )


def build_container(
    settings: Settings | None = None,
    semantic_path: Path = DEFAULT_SEMANTIC_PATH,
    *,
    retriever: HybridRetriever | None = None,
    store: TriageStore | None = None,
    llm: LLMProvider | None = None,
    embedder: EmbeddingProvider | None = None,
    tenant_keys: TenantKeyRegistry | None = None,
    advisories: AdvisoryFeed | None = None,
    compliance_repo: ComplianceRepository | None = None,
) -> Container:
    """Synchronous in-memory assembly for tests and offline demos (no network, no database).

    Retrieval and ingest share one tenant-scoped `InMemoryDocumentIndex` unless a retriever is
    injected. Without an injected feed, compliance compiles fail closed (503): there is no
    network here.
    """
    cfg = settings or Settings()
    if cfg.storage_backend != "memory":
        raise ConfigurationError("build_container is memory-only; use open_runtime for Postgres")
    catalog = load_semantic_catalog(semantic_path)
    bucket = _provider_bucket(cfg)
    embedder = embedder or build_embedder(cfg, None, bucket)
    index = InMemoryDocumentIndex(embedder)
    return assemble(
        cfg,
        catalog,
        retriever=retriever or index,
        store=store or InMemoryTriageStore(catalog),
        documents=index,
        llm=llm or build_llm(cfg, None, bucket),
        embedder=embedder,
        tenant_keys=tenant_keys or InMemoryTenantKeyRegistry(auto_provision=True),
        advisories=advisories or UnavailableAdvisoryFeed(),
        compliance_repo=compliance_repo or InMemoryComplianceRepository(),
    )


def build_compliance_refresher(
    cfg: Settings, compiler: ComplianceCompiler, repository: ComplianceRepository
) -> ComplianceRefresher | None:
    if cfg.compliance_refresh_interval_s == 0 or cfg.advisory_feed == "disabled":
        return None
    return ComplianceRefresher(
        compiler,
        repository,
        max_age=timedelta(seconds=cfg.compliance_refresh_interval_s),
        batch=cfg.compliance_refresh_batch,
    )


def build_advisory_feed(cfg: Settings, client: httpx.AsyncClient) -> AdvisoryFeed:
    if cfg.advisory_feed == "disabled":
        return UnavailableAdvisoryFeed()
    return OsvKevAdvisoryFeed(client)


@asynccontextmanager
async def open_runtime(
    settings: Settings | None = None,
    semantic_path: Path = DEFAULT_SEMANTIC_PATH,
    *,
    wrap_llm: Callable[[LLMProvider], LLMProvider] | None = None,
) -> AsyncIterator[Container]:
    """Own every long-lived resource (HTTP client, DB pool) for one process lifetime.

    `wrap_llm` decorates the configured provider, for example to record prompts in a demo.
    """
    cfg = settings or Settings()
    catalog = load_semantic_catalog(semantic_path)
    async with AsyncExitStack() as stack:
        client = await stack.enter_async_context(
            httpx.AsyncClient(
                timeout=httpx.Timeout(30.0, connect=5.0),
                limits=httpx.Limits(max_connections=10, max_keepalive_connections=5),
            )
        )
        bucket = _provider_bucket(cfg)
        llm = build_llm(cfg, client, bucket)
        if wrap_llm is not None:
            llm = wrap_llm(llm)
        embedder = build_embedder(cfg, client, bucket)
        retriever: HybridRetriever
        store: TriageStore
        documents: DocumentStore
        tenant_keys: TenantKeyRegistry
        compliance_repo: ComplianceRepository
        if cfg.storage_backend == "postgres":
            pool = create_pool(cfg)
            await pool.open(wait=True, timeout=30.0)
            stack.push_async_callback(pool.close)
            caps = await verify_database(pool)
            retriever = PostgresHybridRetriever(pool, embedder, caps)
            store = PostgresTriageStore(pool)
            documents = PostgresDocumentStore(pool)
            tenant_keys = CachedTenantKeyRegistry(
                PostgresTenantKeyRegistry(pool), ttl_seconds=cfg.tenant_key_cache_ttl_s
            )
            compliance_repo = PostgresComplianceRepository(pool)
        else:
            index = InMemoryDocumentIndex(embedder)
            retriever, documents = index, index
            store = InMemoryTriageStore(catalog)
            tenant_keys = InMemoryTenantKeyRegistry(auto_provision=True)
            compliance_repo = InMemoryComplianceRepository()
        yield assemble(
            cfg,
            catalog,
            retriever=retriever,
            store=store,
            documents=documents,
            llm=llm,
            embedder=embedder,
            tenant_keys=tenant_keys,
            advisories=build_advisory_feed(cfg, client),
            compliance_repo=compliance_repo,
        )
