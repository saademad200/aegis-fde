"""Generate an Ed25519 A2A signing key (ADR-012) and print the settings to deploy it.

    uv run python scripts/a2a_keygen.py

Rotation: deploy the new AEGIS_A2A_SIGNING_KEY and add the *old* public `x` to
AEGIS_A2A_RETIRED_PUBLIC_KEYS, so partners holding cards signed by the old key keep
verifying them until their caches roll over (at least the 300 s JWKS max-age). Then remove
the retired key.
"""

from __future__ import annotations

import json
import secrets

from aegis.security.jws import Ed25519Signer, b64url_encode


def main() -> None:
    seed = secrets.token_bytes(32)
    signer = Ed25519Signer.from_seed(seed)
    print("# Secret: store in the host's secret manager, never in git.")
    print(f"AEGIS_A2A_SIGNING_KEY={b64url_encode(seed)}")
    print("\n# Public (safe to share):")
    print(f"kid: {signer.kid}")
    print(f"x:   {signer.jwk.x}")
    print("# When rotating away from this key later, retire it with:")
    print(f"AEGIS_A2A_RETIRED_PUBLIC_KEYS={json.dumps([signer.jwk.x])}")


if __name__ == "__main__":
    main()
