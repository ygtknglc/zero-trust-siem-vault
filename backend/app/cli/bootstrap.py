"""Bootstrap isolated tenants, users, and API keys for the ZeroVault attack simulator.

Connects via the superuser DSN (`SET LOCAL ROLE vault_owner`), generates randomized tenant
names on every run so `make simulate` can be executed repeatedly without collisions, and
returns raw API keys exclusively in-memory / stdout JSON to the simulator.
Never deletes or cleans up prior data so forensic evidence remains in the database.
"""
import argparse
from collections.abc import Sequence
from dataclasses import asdict, dataclass
import json
import os
import secrets
from uuid import UUID, uuid4

import psycopg

from app.core.security import Role, generate_api_key


@dataclass(frozen=True)
class ProvisionedActor:
    user_id: str
    email: str
    role: Role
    key_id: str
    key_prefix: str
    raw_key: str


@dataclass(frozen=True)
class ProvisionedTenant:
    label: str
    tenant_id: str
    name: str
    exfil_threshold_per_min: int
    actors: dict[str, ProvisionedActor]


def default_superuser_conninfo() -> str:
    host = os.environ.get("DB_HOST", "127.0.0.1")
    port = int(os.environ.get("DB_PORT", os.environ.get("POSTGRES_PORT", "5432")))
    dbname = os.environ.get("DB_NAME", os.environ.get("POSTGRES_DB", "vault"))
    user = os.environ.get("POSTGRES_USER", "postgres")
    password = os.environ.get("POSTGRES_PASSWORD", "postgres")
    return f"host={host} port={port} dbname={dbname} user={user} password={password}"


def create_tenant_with_actors(
    conn: psycopg.Connection,
    *,
    label: str,
    base_name: str,
    run_tag: str,
    exfil_threshold_per_min: int = 50,
    roles: dict[str, Role] | None = None,
) -> ProvisionedTenant:
    """Create one organization, its users, and fresh `zt_<prefix8>_<secret>` API keys."""
    role_map: dict[str, Role] = roles or {
        "admin": "tenant_admin",
        "developer": "developer",
        "auditor": "auditor",
    }
    tenant_uuid: UUID = uuid4()
    org_name = f"{base_name}-{run_tag}"

    with conn.transaction():
        conn.execute(
            """
            INSERT INTO organizations (tenant_id, name, exfil_threshold_per_min)
            VALUES (%s, %s, %s)
            """,
            (tenant_uuid, org_name, exfil_threshold_per_min),
        )

        actors: dict[str, ProvisionedActor] = {}
        for slot, role in role_map.items():
            user_uuid = uuid4()
            key_uuid = uuid4()
            email = f"{slot}.{run_tag}@{base_name}.sim.local"
            generated = generate_api_key()

            conn.execute(
                """
                INSERT INTO users (user_id, tenant_id, email, role)
                VALUES (%s, %s, %s, %s)
                """,
                (user_uuid, tenant_uuid, email, role),
            )
            conn.execute(
                """
                INSERT INTO api_keys (key_id, tenant_id, user_id, key_prefix, key_hash)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (key_uuid, tenant_uuid, user_uuid, generated.key_prefix, generated.key_hash),
            )
            actors[slot] = ProvisionedActor(
                user_id=str(user_uuid),
                email=email,
                role=role,
                key_id=str(key_uuid),
                key_prefix=generated.key_prefix,
                raw_key=generated.raw_key,
            )

    return ProvisionedTenant(
        label=label,
        tenant_id=str(tenant_uuid),
        name=org_name,
        exfil_threshold_per_min=exfil_threshold_per_min,
        actors=actors,
    )


def bootstrap_simulation_world(
    *,
    conninfo: str | None = None,
    run_tag: str | None = None,
) -> dict[str, ProvisionedTenant]:
    """Provision `acme`, `globex`, and isolated per-scenario tenants for a simulator run."""
    dsn = conninfo if conninfo is not None else default_superuser_conninfo()
    tag = run_tag if run_tag is not None else secrets.token_hex(4)

    specs: list[tuple[str, str, int, dict[str, Role]]] = [
        (
            "acme",
            "acme",
            50,
            {
                "admin": "tenant_admin",
                "developer": "developer",
                "probe_dev": "developer",
                "auditor": "auditor",
            },
        ),
        (
            "globex",
            "globex",
            10,  # Lower threshold so Scenario 6 exfiltration triggers deterministically
            {
                "admin": "tenant_admin",
                "developer": "developer",
                "exfil_dev": "developer",
                "auditor": "auditor",
            },
        ),
        ("dba_7a", "rogue-7a-seqgap", 50, {"developer": "developer"}),
        ("dba_7b", "rogue-7b-hashmod", 50, {"developer": "developer"}),
        ("dba_7c", "rogue-7c-recompute", 50, {"developer": "developer"}),
        ("dba_7d", "rogue-7d-truncate", 50, {"developer": "developer"}),
        ("dba_7e", "rogue-7e-forged", 50, {"developer": "developer"}),
        ("dba_7f", "rogue-7f-replay", 5, {"developer": "developer"}),
        ("dba_8", "rogue-8-blind", 50, {"admin": "tenant_admin", "developer": "developer"}),
    ]

    world: dict[str, ProvisionedTenant] = {}
    with psycopg.connect(dsn, autocommit=False) as conn:
        for label, base_name, exfil_thr, roles in specs:
            world[label] = create_tenant_with_actors(
                conn,
                label=label,
                base_name=base_name,
                run_tag=tag,
                exfil_threshold_per_min=exfil_thr,
                roles=roles,
            )
    return world


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Provision randomized tenants, users, and API keys for the attack simulator."
    )
    parser.add_argument("--run-tag", default=None, help="Optional suffix tag (default: random 8-hex).")
    args = parser.parse_args(argv)

    world = bootstrap_simulation_world(run_tag=args.run_tag)
    payload = {k: asdict(v) for k, v in world.items()}
    print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
