"""Send one HMAC-signed triage webhook and poll the run until it reaches a final state.

    uv run python scripts/send_triage.py --org <organization_id> \
        --query "What is the triage deadline for a P1 outage?"

Signs with the tenant's own webhook key (ADR-011): `--tenant-key`, else
AEGIS_TENANT_WEBHOOK_KEY, else (local convenience only) the key derived from the server's
master key exactly as the server resolves it, so the two cannot disagree. After a rotation,
pass `--key-version` or the new key from `scripts/tenant_key.py`.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import time
from uuid import UUID

import httpx

from aegis.config import Settings
from aegis.protocols.tenant_auth import canonical_get_payload
from aegis.security.webhook import compute_webhook_signature
from aegis.security.webhook_keys import derive_webhook_secret

FINAL_STATES = frozenset({"COMPLETED", "ESCALATED", "FAILED"})


def signed_headers(secret: str, payload: bytes, org: UUID | None = None) -> dict[str, str]:
    ts = int(time.time())
    return {
        **({"X-Aegis-Organization": str(org)} if org is not None else {}),
        "X-Aegis-Timestamp": str(ts),
        "X-Aegis-Signature": compute_webhook_signature(secret, ts, payload),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--org", required=True, type=UUID)
    parser.add_argument("--query", required=True)
    parser.add_argument("--key", default=None, help="idempotency key (default: random)")
    parser.add_argument("--wait", type=float, default=30.0, help="seconds to poll; 0 = no poll")
    parser.add_argument("--tenant-key", default=os.environ.get("AEGIS_TENANT_WEBHOOK_KEY"))
    parser.add_argument("--key-version", type=int, default=1, help="when deriving locally")
    args = parser.parse_args()
    secret = args.tenant_key or derive_webhook_secret(
        Settings().webhook_master_key.get_secret_value(), args.org, args.key_version
    )

    body = json.dumps(
        {
            "organization_id": str(args.org),
            "idempotency_key": args.key or f"demo-{secrets.token_hex(8)}",
            "query": args.query,
        }
    ).encode()
    with httpx.Client(base_url=args.url, timeout=10.0) as client:
        response = client.post(
            "/api/v1/triage",
            content=body,
            headers={"Content-Type": "application/json", **signed_headers(secret, body, args.org)},
        )
        replayed = response.headers.get("Idempotent-Replayed") == "true"
        print(f"POST /api/v1/triage -> {response.status_code}{' (replayed)' if replayed else ''}")
        print(json.dumps(response.json(), indent=2))
        if response.status_code != 202 or args.wait <= 0:
            return

        path = f"/api/v1/runs/{response.json()['run_id']}"
        query = f"organization_id={args.org}"
        deadline = time.monotonic() + args.wait
        while time.monotonic() < deadline:
            run = client.get(
                f"{path}?{query}",
                headers=signed_headers(secret, canonical_get_payload("GET", path, query)),
            )
            run.raise_for_status()
            if run.json()["state"] in FINAL_STATES:
                print(f"GET {path} -> {run.status_code}")
                print(json.dumps(run.json(), indent=2))
                return
            time.sleep(1.0)
        print(f"Run still pending after {args.wait:.0f}s (is AEGIS_WORKER_ENABLED=true?)")


if __name__ == "__main__":
    main()
