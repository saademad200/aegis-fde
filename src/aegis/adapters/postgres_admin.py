"""Operator-side Postgres setup: database, migrations, the NOBYPASSRLS login, tenants.

These run with a superuser (admin) DSN from scripts, never from the web process: the service
itself connects only as a login role that is a member of `aegis_app` and refuses anything
that bypasses row-level security (`verify_database`).
"""

from __future__ import annotations

from pathlib import Path
from typing import Final
from urllib.parse import quote
from uuid import UUID, uuid5

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo

# Tenant slugs map to stable organization ids, so scripts agree on them without a lookup.
TENANT_NAMESPACE: Final = UUID("2b8f6a64-5d0e-4d6c-9d55-0c7b8e1f4a21")


def tenant_id_for_slug(slug: str) -> UUID:
    return uuid5(TENANT_NAMESPACE, slug)


def ensure_database(root_url: str, name: str) -> str:
    """Create database `name` if missing; return its admin DSN."""
    with psycopg.connect(root_url, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_database WHERE datname = %s", (name,)).fetchone()
        if exists is None:
            conn.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    return make_conninfo(root_url, dbname=name)


def apply_migrations(admin_url: str, migrations_dir: Path) -> list[str]:
    """Apply versioned migrations not yet recorded in `schema_migrations`, in name order."""
    applied: list[str] = []
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations ("
            " version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())"
        )
        done = {row[0] for row in conn.execute("SELECT version FROM schema_migrations")}
        for path in sorted(migrations_dir.glob("*.sql")):
            if path.name in done:
                continue
            with conn.transaction():
                conn.execute(path.read_bytes())
                conn.execute("INSERT INTO schema_migrations (version) VALUES (%s)", (path.name,))
            applied.append(path.name)
    return applied


def ensure_login(admin_url: str, login: str, password: str) -> None:
    """Create or reset a NOSUPERUSER NOBYPASSRLS login that is a member of `aegis_app`."""
    with psycopg.connect(admin_url, autocommit=True) as conn:
        exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (login,)).fetchone()
        verb = "ALTER" if exists else "CREATE"
        conn.execute(
            sql.SQL(verb + " ROLE {} LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD {}").format(
                sql.Identifier(login), sql.Literal(password)
            )
        )
        conn.execute(sql.SQL("GRANT aegis_app TO {}").format(sql.Identifier(login)))


def ensure_tenant(admin_url: str, slug: str) -> UUID:
    """Register a tenant (an `organizations` row) if missing; return its id."""
    org = tenant_id_for_slug(slug)
    with psycopg.connect(admin_url, autocommit=True) as conn:
        conn.execute(
            "INSERT INTO organizations (id, slug) VALUES (%s, %s) ON CONFLICT (id) DO NOTHING",
            (org, slug),
        )
    return org


def login_url(admin_url: str, database: str, login: str, password: str) -> str:
    """DSN for the app login on the same server as `admin_url`."""
    root = conninfo_to_dict(admin_url)
    host, port = root.get("host", "localhost"), root.get("port", 5432)
    user, secret = quote(login, safe=""), quote(password, safe="")
    return f"postgresql://{user}:{secret}@{host}:{port}/{database}"
