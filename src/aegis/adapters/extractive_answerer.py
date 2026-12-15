"""Offline stand-in for the generation model: it quotes a passage, it does not write one.

`llm_provider=extractive` lets the quick start run with no model at all while keeping the
production workflow intact: the same guardrails, retrieval, schema gate and cite-or-escalate
rule decide the outcome. Instead of generating, it reads the chunks the workflow sent and
quotes the sentence that best matches the question.

Its confidence is a stated heuristic, not a probability: the share of the question's topic
words that appear in the quoted chunk. It recommends COMPLETED only when every topic word
is present, so a question the documents do not answer escalates. Word matching, not
meaning: a paraphrased question can miss a passage a real model would find.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Final
from uuid import UUID

from aegis.domain.documents import content_terms
from aegis.domain.models import LLMResult, TokenBudget

EXTRACTIVE_MODEL_ID: Final = "offline-extractive"
QUOTE_LABEL: Final = "No model wrote this answer; it quotes the best-matching passage"
MAX_QUOTE_CHARS: Final = 600

_BLOCK: Final = re.compile(
    r'<untrusted_data nonce="([0-9a-f]+)"([^>]*)>\n(.*?)\n</untrusted_data nonce="\1">',
    re.DOTALL,
)
_ATTRIBUTE: Final = re.compile(r'([a-z_]+)="([^"]*)"')
_SENTENCE: Final = re.compile(r"(?<=[.!?])\s+|\n+")


@dataclass(frozen=True, slots=True)
class _Passage:
    chunk_id: UUID
    text: str


class ExtractiveAnswerer:
    """LLMProvider that answers by quotation. No network, no weights, no randomness."""

    async def generate_structured(
        self,
        *,
        system_prompt: str,
        untrusted_xml: str,
        budget: TokenBudget,
    ) -> LLMResult:
        _ = (system_prompt, budget)
        question, passages = _parse(untrusted_xml)
        wanted = content_terms(question)
        best: tuple[float, _Passage] | None = None
        for passage in passages:
            coverage = _coverage(wanted, passage.text)
            if best is None or coverage > best[0]:
                best = (coverage, passage)

        if best is None or best[0] == 0.0:
            decision = {
                "summary": "No passage in this tenant's documents matches the question.",
                "confidence_score": 0.0,
                "recommended_action": "ESCALATED",
                "cited_chunk_ids": [],
            }
        else:
            coverage, passage = best
            decision = {
                "summary": f'{QUOTE_LABEL}: "{_best_sentence(wanted, passage.text)}"',
                "confidence_score": round(coverage, 3),
                "recommended_action": "COMPLETED" if coverage == 1.0 else "ESCALATED",
                "cited_chunk_ids": [str(passage.chunk_id)],
            }
        # No model ran, so no model tokens were spent.
        return LLMResult(
            raw_text=json.dumps(decision),
            input_tokens=0,
            output_tokens=0,
            model_id=EXTRACTIVE_MODEL_ID,
        )


def _parse(untrusted_xml: str) -> tuple[str, list[_Passage]]:
    question = ""
    passages: list[_Passage] = []
    for match in _BLOCK.finditer(untrusted_xml):
        attributes = dict(_ATTRIBUTE.findall(match.group(2)))
        if attributes.get("role") == "query":
            question = match.group(3)
        elif "chunk_id" in attributes:
            passages.append(_Passage(UUID(attributes["chunk_id"]), match.group(3)))
    return question, passages


def _coverage(wanted: frozenset[str], text: str) -> float:
    return len(wanted & content_terms(text)) / len(wanted) if wanted else 0.0


def _best_sentence(wanted: frozenset[str], text: str) -> str:
    """The sentence with the most question words; the first one wins a tie."""
    lines = text.split("\n")
    # Chunks start with their heading path ("Incidents > P1"); quote the passage, not the title.
    has_heading = (
        len(lines) > 2
        and not lines[1].strip()
        and not lines[0].rstrip().endswith((".", "!", "?", ":"))
    )
    body = "\n".join(lines[2:]) if has_heading else text
    sentences = [s.strip() for s in _SENTENCE.split(body) if s.strip()] or [text.strip()]
    best = max(sentences, key=lambda s: len(wanted & content_terms(s)))
    flat = " ".join(best.split())
    return flat if len(flat) <= MAX_QUOTE_CHARS else flat[: MAX_QUOTE_CHARS - 1] + "…"
