"""Serverless ASGI entrypoint for a stateless demo deployment (e.g. Vercel).

This exposes the FastAPI app as a module-level `app` object, which serverless Python
platforms import directly. It runs the **in-memory** backend: no Postgres, no network, and
no background workers. State is per-instance and resets on every cold start, so this is a
live demo of the API surface — the OpenAPI docs, the signed A2A agent card and JWKS, the
governed-metric SQL, health, and the request-signed triage and compliance routes — not the
production topology, which needs Postgres (ADR-002) and a long-lived worker (ADR-015).

The real deployment target builds its container through `open_runtime` against Postgres;
see the README. Operator settings (a console token, a dossier-signing key, a webhook master
key) are read from the platform's environment as usual, so a demo can enable the console or
dossier signatures without a code change.
"""

from __future__ import annotations

import pathlib
import sys

# Resolve `aegis` from the source tree so the app runs from a plain checkout, whether or not
# the platform also pip-installs the project.
_SRC = pathlib.Path(__file__).resolve().parent.parent / "src"
if _SRC.is_dir() and str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

from aegis.bootstrap import build_container  # noqa: E402
from aegis.config import Settings  # noqa: E402
from aegis.protocols.rest_api import create_app  # noqa: E402

# Pin the demo backend explicitly, ignoring any local .env, while still honouring real
# platform environment variables (AEGIS_*) for optional secrets like AEGIS_CONSOLE_TOKEN.
_settings = Settings(  # type: ignore[call-arg]
    _env_file=None,
    storage_backend="memory",
    llm_provider="fake",
    embedding_provider="fake",
    worker_enabled=False,
)

app = create_app(build_container(_settings))
