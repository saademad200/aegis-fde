"""Compile a compliance dossier from an SBOM file and download the evidence export.

    uv run python scripts/compile_dossier.py --org <organization_id> --watchlist pump-gateway \
        --framework EU_CRA_ART14 --sbom bom.cdx.json --out dossier.zip

`--framework` is EU_CRA_ART14, MEDTECH_POSTMARKET or FEDRAMP_CR26_VDR (with
`--fedramp-class b|c|d`). Optional `--evaluations` and `--evidence` name JSON files holding
the request's `evaluations` list and `evidence` object. `--out` ending in .zip, .md or .json
picks the export format; verify a ZIP with `unzip dossier.zip && sha256sum -c SHA256SUMS`.
Signs with the tenant key exactly as `send_triage.py` does (ADR-011).
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from typing import Any
from urllib.parse import urlencode
from uuid import UUID

import httpx

from aegis.config import Settings
from aegis.protocols.tenant_auth import canonical_get_payload
from aegis.security.webhook import compute_webhook_signature
from aegis.security.webhook_keys import derive_webhook_secret

FORMATS = {".zip": "zip", ".md": "md", ".json": "json"}


def _signed(secret: str, payload: bytes, org: UUID | None = None) -> dict[str, str]:
    ts = int(time.time())
    headers = {
        "X-Aegis-Timestamp": str(ts),
        "X-Aegis-Signature": compute_webhook_signature(secret, ts, payload),
    }
    if org is not None:
        headers["X-Aegis-Organization"] = str(org)
    return headers


def _load_json(path: Path | None, default: Any) -> Any:
    return json.loads(path.read_text(encoding="utf-8")) if path is not None else default


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default="http://127.0.0.1:8000")
    parser.add_argument("--org", required=True, type=UUID)
    parser.add_argument("--watchlist", required=True)
    parser.add_argument("--framework", required=True)
    parser.add_argument("--fedramp-class", default=None, choices=["b", "c", "d"])
    parser.add_argument("--sbom", required=True, type=Path)
    parser.add_argument("--evaluations", type=Path, default=None)
    parser.add_argument("--evidence", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=Path("dossier.zip"))
    parser.add_argument("--tenant-key", default=os.environ.get("AEGIS_TENANT_WEBHOOK_KEY"))
    parser.add_argument("--key-version", type=int, default=1, help="when deriving locally")
    args = parser.parse_args()
    fmt = FORMATS.get(args.out.suffix.lower())
    if fmt is None:
        parser.error("--out must end in .zip, .md or .json")
    secret = args.tenant_key or derive_webhook_secret(
        Settings().webhook_master_key.get_secret_value(), args.org, args.key_version
    )

    payload: dict[str, Any] = {
        "organization_id": str(args.org),
        "framework": args.framework,
        "sbom_json": args.sbom.read_text(encoding="utf-8"),
        "evaluations": _load_json(args.evaluations, []),
        "evidence": _load_json(args.evidence, {}),
    }
    if args.fedramp_class:
        payload["fedramp_class"] = args.fedramp_class
    body = json.dumps(payload).encode()
    base = f"/api/v1/compliance/watchlists/{args.watchlist}"
    with httpx.Client(base_url=args.url, timeout=120.0) as client:
        created = client.post(
            f"{base}/dossiers",
            content=body,
            headers={"Content-Type": "application/json", **_signed(secret, body, args.org)},
        )
        print(f"POST {base}/dossiers -> {created.status_code}")
        if created.status_code != 201:
            print(created.text, file=sys.stderr)
            sys.exit(1)
        result = created.json()
        print(json.dumps({k: result[k] for k in ("dossier_sha256", "summary")}, indent=2))
        for unmatched in result["unmatched_evaluations"]:
            print(f"warning: evaluation matched no finding: {unmatched}", file=sys.stderr)

        path = f"{base}/dossier"
        query = urlencode({"organization_id": str(args.org), "format": fmt})
        export = client.get(
            f"{path}?{query}", headers=_signed(secret, canonical_get_payload("GET", path, query))
        )
        export.raise_for_status()
    args.out.write_bytes(export.content)
    print(
        f"wrote {args.out} ({len(export.content)} bytes, sha256 "
        f"{hashlib.sha256(export.content).hexdigest()})"
    )


if __name__ == "__main__":
    main()
