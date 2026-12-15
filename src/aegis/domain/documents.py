"""Documents as the kit ingests them: parsed source text, chunking and de-duplication.

Pure functions, no I/O. Adapters turn files into `SourceDocument`s
(`adapters/document_sources.py`); the ingest service (`agents/ingest.py`) chunks, embeds and
stores them for one tenant. Token counts here are estimates (words x 4/3); a deployment that
needs exact budgets swaps `estimate_tokens` for its model's tokenizer.
"""

from __future__ import annotations

import hashlib
import math
import re
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal

MediaType = Literal["text/markdown", "text/plain", "application/pdf"]

DEFAULT_MAX_TOKENS: Final = 220
DEFAULT_OVERLAP_TOKENS: Final = 40
MIN_BODY_TOKENS: Final = 32
MAX_EXTERNAL_REF_CHARS: Final = 512
MAX_TITLE_CHARS: Final = 200

_HEADING: Final = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t]*#*[ \t]*$")
_FENCE: Final = re.compile(r"^[ \t]{0,3}(```|~~~)")
_PARAGRAPH_BREAK: Final = re.compile(r"\n[ \t]*\n+")
_SENTENCE_END: Final = re.compile(r"(?<=[.!?;:])\s+(?=\S)")
_CONTROL: Final = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]")
_WORD: Final = re.compile(r"[a-z0-9]+")
_SUFFIXES: Final = ("ments", "ment", "ings", "ing", "ies", "ied", "es", "ed", "s")

# Question words and glue that carry no topic; used by word-overlap scoring, not by Postgres
# full-text search (which applies its own English dictionary).
_STOPWORD_TEXT: Final = (
    "a about after all also am an and any are as at be been before being by can could did do "
    "does doing done for from had has have how i if in into is it its many may me might much "
    "must my no not of on or our ours should so than that the their them then there these they "
    "this those "
    "to too us was we were what when where which while who whom why will with would you your"
)
STOPWORDS: Final = frozenset(_STOPWORD_TEXT.split())


@dataclass(frozen=True, slots=True)
class SourceDocument:
    """One parsed file. `external_ref` is its stable id inside the tenant (its relative path)."""

    external_ref: str
    title: str
    pages: tuple[str, ...]
    media_type: MediaType

    def __post_init__(self) -> None:
        if not self.external_ref or len(self.external_ref) > MAX_EXTERNAL_REF_CHARS:
            raise ValueError(f"external_ref must be 1-{MAX_EXTERNAL_REF_CHARS} characters")
        if _CONTROL.search(self.external_ref):
            raise ValueError("external_ref must not contain control characters")
        if not self.title.strip() or len(self.title) > MAX_TITLE_CHARS:
            raise ValueError(f"title must be 1-{MAX_TITLE_CHARS} characters")
        if not self.pages:
            raise ValueError("a document needs at least one page of text")

    @property
    def sha256(self) -> str:
        """Digest of everything that shapes the stored chunks: title, format and text."""
        digest = hashlib.sha256()
        for part in (self.title, self.media_type, *self.pages):
            digest.update(part.encode("utf-8"))
            digest.update(b"\x00")
        return digest.hexdigest()


@dataclass(frozen=True, slots=True)
class TextChunk:
    index: int
    content: str
    token_count: int
    page_number: int | None


@dataclass(frozen=True, slots=True)
class EmbeddedChunk:
    chunk: TextChunk
    embedding: tuple[float, ...]


@dataclass(frozen=True, slots=True)
class DocumentRecord:
    """What the store keeps about a document besides its chunks."""

    external_ref: str
    title: str
    sha256: str
    embedding_model: str
    metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class DocumentFingerprint:
    """Enough to tell whether re-ingesting a document would change anything."""

    sha256: str
    embedding_model: str


def estimate_tokens(text: str) -> int:
    """About 4 tokens per 3 English words; never below 1 (the schema requires > 0)."""
    return max(1, math.ceil(len(text.split()) * 4 / 3))


def content_terms(text: str) -> frozenset[str]:
    """Lower-cased, lightly stemmed topic words: the unit of the offline word-overlap scores."""
    return frozenset(_stem(word) for word in _WORD.findall(text.lower()) if word not in STOPWORDS)


def _stem(word: str) -> str:
    for suffix in _SUFFIXES:
        if word.endswith(suffix) and len(word) - len(suffix) >= 3:
            word = word[: -len(suffix)]
            break
    return word[:-1] if word.endswith("e") and len(word) > 4 else word


def markdown_title(text: str) -> str | None:
    """The first level-one heading outside a code fence, if any."""
    in_fence = False
    for line in text.splitlines():
        if _FENCE.match(line):
            in_fence = not in_fence
            continue
        match = _HEADING.match(line)
        if not in_fence and match and len(match.group(1)) == 1:
            return match.group(2).strip()[:MAX_TITLE_CHARS]
    return None


def chunk_document(
    document: SourceDocument,
    *,
    max_tokens: int = DEFAULT_MAX_TOKENS,
    overlap_tokens: int = DEFAULT_OVERLAP_TOKENS,
) -> list[TextChunk]:
    """Split a document into retrieval chunks, then drop exact duplicates.

    Markdown is split at headings first, and each chunk starts with its heading path so
    keyword search can match on it. Inside a section, paragraphs are packed greedily up to
    `max_tokens`; an oversized paragraph is split at sentence ends, an oversized sentence at
    word boundaries. When a section needs several chunks, the next chunk repeats the previous
    one's last paragraph or sentence if it is at most `overlap_tokens` long. PDF pages are
    chunked one page at a time, so every chunk keeps its page number.
    """
    if max_tokens < MIN_BODY_TOKENS * 2:
        raise ValueError(f"max_tokens must be at least {MIN_BODY_TOKENS * 2}")
    if not 0 <= overlap_tokens < max_tokens // 2:
        raise ValueError("overlap_tokens must be between 0 and half of max_tokens")
    paged = document.media_type == "application/pdf"
    pieces: list[tuple[str, int | None]] = []
    for page_index, page in enumerate(document.pages, start=1):
        sections = (
            _markdown_sections(page) if document.media_type == "text/markdown" else [("", page)]
        )
        for heading, body in sections:
            budget = max_tokens
            if heading:
                budget = max(MIN_BODY_TOKENS, max_tokens - estimate_tokens(heading))
            for text in _pack(_units(body, budget), budget, overlap_tokens):
                content = f"{heading}\n\n{text}" if heading else text
                pieces.append((content, page_index if paged else None))
    unique = deduplicate(content for content, _ in pieces)
    kept = [piece for piece, keep in zip(pieces, unique, strict=True) if keep]
    return [
        TextChunk(
            index=index,
            content=content,
            token_count=estimate_tokens(content),
            page_number=page,
        )
        for index, (content, page) in enumerate(kept)
    ]


def deduplicate(contents: Iterable[str], seen: set[str] | None = None) -> list[bool]:
    """For each text, whether it is the first of its kind (case and whitespace ignored).

    Near-identical vectors degrade HNSW reachability (SYSTEM_DESIGN §4), so exact repeats are
    dropped before they are embedded. Pass `seen` to de-duplicate across several documents.
    """
    keys = seen if seen is not None else set()
    keep: list[bool] = []
    for content in contents:
        key = normalized_digest(content)
        keep.append(key not in keys)
        keys.add(key)
    return keep


def normalized_digest(content: str) -> str:
    return hashlib.sha256(" ".join(content.lower().split()).encode("utf-8")).hexdigest()


def _markdown_sections(text: str) -> list[tuple[str, str]]:
    """(heading path, body) pairs. The path joins nested headings: "Incidents > P1"."""
    sections: list[tuple[str, str]] = []
    stack: list[tuple[int, str]] = []
    body: list[str] = []
    in_fence = False

    def flush() -> None:
        content = "\n".join(body).strip()
        if content:
            sections.append((" > ".join(title for _, title in stack), content))
        body.clear()

    for line in text.splitlines():
        if _FENCE.match(line):
            in_fence = not in_fence
        match = None if in_fence else _HEADING.match(line)
        if match is None:
            body.append(line)
            continue
        flush()
        level = len(match.group(1))
        while stack and stack[-1][0] >= level:
            stack.pop()
        stack.append((level, match.group(2).strip()))
    flush()
    return sections


def _units(body: str, budget: int) -> list[str]:
    units: list[str] = []
    for paragraph in _PARAGRAPH_BREAK.split(body.strip()):
        paragraph = paragraph.strip()
        if not paragraph:
            continue
        if estimate_tokens(paragraph) <= budget:
            units.append(paragraph)
            continue
        for sentence in _SENTENCE_END.split(" ".join(paragraph.split())):
            units.extend(_split_words(sentence, budget))
    return units


def _split_words(sentence: str, budget: int) -> list[str]:
    if estimate_tokens(sentence) <= budget:
        return [sentence]
    words = sentence.split()
    step = max(1, budget * 3 // 4)
    return [" ".join(words[i : i + step]) for i in range(0, len(words), step)]


def _pack(units: Sequence[str], budget: int, overlap_tokens: int) -> list[str]:
    chunks: list[str] = []
    current: list[str] = []
    used = 0
    for unit in units:
        cost = estimate_tokens(unit)
        if current and used + cost > budget:
            chunks.append("\n\n".join(current))
            carry = current[-1]
            carry_cost = estimate_tokens(carry)
            # Repeat a short trailing unit as overlap, but never a whole previous chunk.
            if len(current) > 1 and carry_cost <= overlap_tokens and carry_cost + cost <= budget:
                current, used = [carry], carry_cost
            else:
                current, used = [], 0
        current.append(unit)
        used += cost
    if current:
        chunks.append("\n\n".join(current))
    return chunks
