from __future__ import annotations

import pytest

from aegis.agents.manifests import ALL_MICRO_AGENTS, ProtocolSurface
from aegis.domain.errors import SecurityViolationError
from aegis.protocols.a2a_card import AgentCard, verify_agent_card
from aegis.security.jws import Ed25519Signer, build_jwks


def test_every_micro_agent_has_fewer_than_ten_tools_and_topics() -> None:
    """Enforce ADR-008: micro-agent decomposition (<10 tools and <10 topics per agent)."""
    for agent in ALL_MICRO_AGENTS:
        assert len(agent.tools) < 10, f"{agent.agent_id} exceeds <10 tool cap"
        assert len(agent.allowed_topics) < 10, f"{agent.agent_id} exceeds <10 topic cap"
        assert len(set(agent.tools)) == len(agent.tools), f"Duplicate tools in {agent.agent_id}"


def test_readonly_mcp_agents_cannot_mutate_state() -> None:
    """Enforce ADR-007: MCP read-only surface never carries direct write mutation capability."""
    for agent in ALL_MICRO_AGENTS:
        if agent.protocol == ProtocolSurface.MCP_READONLY:
            assert agent.can_mutate_state is False
        assert agent.requires_human_approval_for_writes is True


def test_a2a_agent_card_signing_and_tamper_detection() -> None:
    signer = Ed25519Signer.from_seed(bytes(range(32)))
    card = AgentCard(
        agent_id="aegis-fde-core",
        organization_domain="example.com",
        capabilities=("semantic_kpi_query", "hybrid_rag_triage"),
    ).sign(signer)
    jwks = build_jwks(signer.jwk)
    assert verify_agent_card(card, jwks, expected_domain="example.com") == signer.kid

    tampered = card.model_copy(update={"capabilities": ("unrestricted_write",)})
    with pytest.raises(SecurityViolationError):
        verify_agent_card(tampered, jwks, expected_domain="example.com")
