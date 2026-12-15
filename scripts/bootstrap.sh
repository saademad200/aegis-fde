#!/usr/bin/env bash
# Install dependencies and run the same gates CI runs. Safe to re-run.
set -euo pipefail

echo "[1/4] Checking uv installation..."
if ! command -v uv >/dev/null 2>&1; then
  echo "uv not found. Install via: curl -LsSf https://astral.sh/uv/install.sh | sh"
  exit 1
fi

echo "[2/4] Syncing Python 3.11+ dependencies..."
uv sync --all-groups

echo "[3/4] Running static analysis (ruff + mypy --strict)..."
uv run ruff check src tests scripts
uv run ruff format --check src tests scripts
uv run mypy src scripts

echo "[4/4] Running the test suite..."
uv run pytest

echo "Bootstrap complete. Next: uv run scripts/quickstart.py"
