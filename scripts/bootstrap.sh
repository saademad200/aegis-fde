#!/usr/bin/env bash
set -euo pipefail

echo "[1/5] Checking uv installation..."
if ! command -v uv >/dev/null 2>&1; then
  echo "uv not found. Install via: curl -LsSf https://astral.sh/uv/install.sh | sh"
  exit 1
fi

echo "[2/5] Syncing Python 3.11+ dependencies..."
uv sync --all-groups

echo "[3/5] Installing obra/superpowers skills (optional if npx present)..."
if command -v npx >/dev/null 2>&1; then
  npx --yes skills add obra/superpowers || echo "Skipped skills install; run manually when online."
fi

echo "[4/5] Running static analysis (ruff + mypy --strict)..."
uv run ruff check src tests
uv run mypy src

echo "[5/5] Running architecture, semantic, security, and unit test suites..."
uv run pytest -v

echo "Bootstrap complete. Next: copy .env.example -> .env and paste CLAUDE_START_PROMPT.md into Claude Code."
