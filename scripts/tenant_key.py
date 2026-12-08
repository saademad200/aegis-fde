"""Issue or rotate a tenant's webhook key (ADR-011). Operator tool: needs the master key.

    uv run python scripts/tenant_key.py show   --org <uuid> [--admin-url <dsn>] [--version N]
    uv run python scripts/tenant_key.py rotate --org <uuid> --admin-url <dsn> [--grace-hours 24]

Keys are derived, never stored: `show` recomputes the key for the tenant's current version
(read from the database when --admin-url is given), and `rotate` bumps the version while the
previous key stays valid for the grace window. Hand the printed key to the tenant only.
"""

from __future__ import annotations

import argparse
from uuid import UUID

import psycopg

from aegis.config import Settings
from aegis.security.webhook_keys import derive_webhook_secret


def current_version(admin_url: str, org: UUID) -> int:
    with psycopg.connect(admin_url) as conn:
        row = conn.execute(
            "SELECT webhook_key_version FROM organizations WHERE id = %s", (org,)
        ).fetchone()
    if row is None:
        raise SystemExit(f"organization {org} not found")
    return int(row[0])


def rotate(admin_url: str, org: UUID, grace_hours: float) -> tuple[int, str]:
    with psycopg.connect(admin_url, autocommit=True) as conn:
        row = conn.execute(
            "SELECT rotate_webhook_key(%s, make_interval(secs => %s))",
            (org, grace_hours * 3600),
        ).fetchone()
        expires = conn.execute(
            "SELECT webhook_prev_key_expires_at FROM organizations WHERE id = %s", (org,)
        ).fetchone()
    assert row is not None and expires is not None
    return int(row[0]), str(expires[0])


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    show = sub.add_parser("show", help="print the tenant's current key")
    show.add_argument("--org", required=True, type=UUID)
    show.add_argument("--admin-url", default=None, help="read the current version from here")
    show.add_argument("--version", type=int, default=None, help="default: current, else 1")
    rot = sub.add_parser("rotate", help="bump the key version, keeping the old one for a grace")
    rot.add_argument("--org", required=True, type=UUID)
    rot.add_argument("--admin-url", required=True)
    rot.add_argument("--grace-hours", type=float, default=24.0)
    args = parser.parse_args()

    master = Settings().webhook_master_key.get_secret_value()
    if args.command == "rotate":
        version, expires = rotate(args.admin_url, args.org, args.grace_hours)
        print(f"rotated to v{version}; the previous key stays valid until {expires}")
    else:
        version = args.version or (
            current_version(args.admin_url, args.org) if args.admin_url else 1
        )
    print(f"v{version}: {derive_webhook_secret(master, args.org, version)}")


if __name__ == "__main__":
    main()
