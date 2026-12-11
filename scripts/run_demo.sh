#!/usr/bin/env bash
# One-command, fully offline demo of the Compliance Evidence & SLA Dossier Compiler.
#
#   scripts/run_demo.sh
#
# Starts the in-memory demo API (scripts/demo_server.py: fake LLM, synthetic OSV/KEV feed,
# dossier signing + console enabled), compiles a signed evidence ZIP from scripts/demo_sbom.cdx.json,
# then proves the ZIP is untampered and the Ed25519 signature is genuine. The server is stopped
# and the temp output directory removed on exit. Non-production by construction (see demo_server.py).
set -euo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

ORG=11111111-1111-1111-1111-111111111111
WATCHLIST=demo-services
FRAMEWORK=MEDTECH_POSTMARKET            # FDA postmarket. Also: EU_CRA_ART14, FEDRAMP_CR26_VDR
MASTER=aegis-demo-master-key            # must equal DEMO_MASTER_KEY in scripts/demo_server.py
HOST=127.0.0.1
PORT=8000
WORK="$(mktemp -d)"
OUT="$WORK/dossier.zip"

cleanup() { kill "${SERVER_PID:-}" 2>/dev/null || true; rm -rf "$WORK"; }
trap cleanup EXIT

echo "==> [1/5] starting demo API on http://$HOST:$PORT ..."
uv run python scripts/demo_server.py >"$WORK/server.log" 2>&1 &
SERVER_PID=$!

echo "==> [2/5] waiting for /health ..."
for _ in $(seq 1 40); do
  if curl -fs "http://$HOST:$PORT/health" >/dev/null 2>&1; then echo "    healthy."; break; fi
  if ! kill -0 "$SERVER_PID" 2>/dev/null; then echo "    server died; see $WORK/server.log"; cat "$WORK/server.log"; exit 1; fi
  sleep 0.5
done

# Derive this tenant's signing key exactly as the server does (no .env involved).
TENANT_KEY="$(uv run python -c "
import sys; sys.path.insert(0, 'src')
from uuid import UUID
from aegis.security.webhook_keys import derive_webhook_secret
print(derive_webhook_secret('$MASTER', UUID('$ORG'), 1))
")"

echo "==> [3/5] compiling a signed dossier from the SBOM (log4j + examplelib) ..."
uv run python scripts/compile_dossier.py \
  --org "$ORG" \
  --watchlist "$WATCHLIST" \
  --framework "$FRAMEWORK" \
  --sbom scripts/demo_sbom.cdx.json \
  --tenant-key "$TENANT_KEY" \
  --out "$OUT" \
  --url "http://$HOST:$PORT"

echo "==> [4/5] unzipping and checking file integrity ..."
( cd "$WORK" && unzip -o "$OUT" >/dev/null && sha256sum -c SHA256SUMS )

echo "==> [5/5] verifying the Ed25519 signature against the published key ..."
uv run python - "$WORK" <<'PY'
import json, sys, pathlib
sys.path.insert(0, "src")
from aegis.security.dossier_signing import DossierSignature, verify_dossier_signature
work = pathlib.Path(sys.argv[1])
dossier = (work / "dossier.json").read_bytes()
sig = DossierSignature(**json.loads((work / "signature.json").read_text()))
ok = verify_dossier_signature(dossier, sig)
tampered = verify_dossier_signature(dossier + b" ", sig)
print(f"    signature valid on real bytes : {ok}")
print(f"    signature valid on tampered   : {tampered}   (must be False)")
assert ok and not tampered, "signature verification failed"
PY

echo
echo "SUCCESS. The signed evidence ZIP verified end to end."
echo "Tip: to explore the console UI, run 'uv run python scripts/demo_server.py' and open"
echo "     http://$HOST:$PORT/console/$ORG/compliance  (Basic auth; password: demo)"
