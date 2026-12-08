"""Shared helpers for the Postgres integration suite (imported by conftest and tests)."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from uuid import UUID, uuid4

import psycopg
from pgvector import HalfVector
from pgvector.psycopg import register_vector
from psycopg.types.json import Jsonb

from aegis.config import Settings


@dataclass(frozen=True)
class PgDatabase:
    admin_url: str
    app_url: str


def app_settings(url: str, **overrides: object) -> Settings:
    return Settings(  # type: ignore[call-arg]
        _env_file=None, storage_backend="postgres", database_url=url, **overrides
    )


@dataclass(frozen=True)
class SeedChunk:
    content: str
    embedding: Sequence[float]
    page: int = 1
    token_count: int = 20


def seed_chunks(admin_url: str, org: UUID, chunks: Sequence[SeedChunk]) -> list[UUID]:
    """Insert one document plus its chunks as the superuser (RLS does not apply)."""
    ids: list[UUID] = []
    with psycopg.connect(admin_url, autocommit=False) as conn:
        register_vector(conn)
        doc_id = uuid4()
        conn.execute(
            "INSERT INTO documents (id, organization_id, external_ref, title,"
            " sha256_digest, metadata)"
            " VALUES (%s, %s, %s, %s, %s, %s)",
            (
                doc_id,
                org,
                f"doc-{doc_id.hex[:8]}",
                "Synthetic policy",
                "0" * 64,
                Jsonb({"embedding_model": "hashing-fake-768"}),
            ),
        )
        with conn.cursor() as cur:
            rows = []
            for index, chunk in enumerate(chunks):
                chunk_id = uuid4()
                ids.append(chunk_id)
                rows.append(
                    (
                        chunk_id,
                        org,
                        doc_id,
                        index,
                        chunk.page,
                        chunk.content,
                        chunk.token_count,
                        HalfVector(list(chunk.embedding)),
                    )
                )
            cur.executemany(
                "INSERT INTO document_chunks (id, organization_id, document_id, chunk_index,"
                " page_number, content, token_count, embedding) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
                rows,
            )
        conn.commit()
    return ids
