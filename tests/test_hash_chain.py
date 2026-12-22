"""F4 per-tenant SHA-256 hash-chain, canonical serialization, and API audit tests."""
import base64
from datetime import datetime, timezone
import uuid

import httpx
import psycopg
from psycopg import errors
import pytest
import pytest_asyncio

from app.core.crypto import init_key_provider, set_key_provider
from app.core.db import close_pool, init_pool
from app.core.security import generate_api_key
from app.main import app
from app.siem.chain_hash import (
    SYSTEM_CHAIN_ID,
    canonicalize_audit_record,
    compute_entry_hash,
    compute_genesis_hash,
    init_row_signing_key,
    set_row_signing_key,
    sign_audit_row_fields,
)
from conftest import SUPERUSER, _connect

KEK_V1_B64 = base64.b64encode(b"\x33" * 32).decode("ascii")


def _fetch_chain_rows(conn: psycopg.Connection, chain_id: uuid.UUID) -> list[dict]:
    cur = conn.execute(
        """
        SELECT log_id, chain_id, chain_seq, tenant_id, actor_id, api_key_id,
               action_type, target_resource, pg_catalog.host(ip_address) AS ip_host,
               user_agent, request_id, created_at, prev_hash, curr_hash, signer, event_id, app_sig,
               tableoid::regclass::text AS part_name
        FROM audit_logs
        WHERE chain_id = %s
        ORDER BY chain_seq ASC
        """,
        (chain_id,),
    )
    cols = [desc.name for desc in cur.description]
    return [dict(zip(cols, row, strict=True)) for row in cur.fetchall()]


def _assert_chain_intact(rows: list[dict], chain_id: uuid.UUID) -> None:
    expected_prev = compute_genesis_hash(chain_id)
    for idx, row in enumerate(rows, start=1):
        assert row["chain_id"] == chain_id
        assert row["chain_seq"] == idx
        assert bytes(row["prev_hash"]) == expected_prev
        app_sig = bytes(row["app_sig"]) if row["app_sig"] is not None else None
        recomputed = compute_entry_hash(
            chain_id=row["chain_id"],
            chain_seq=row["chain_seq"],
            tenant_id=row["tenant_id"],
            actor_id=row["actor_id"],
            api_key_id=row["api_key_id"],
            action_type=row["action_type"],
            target_resource=row["target_resource"],
            ip_host=row["ip_host"],
            user_agent=row["user_agent"],
            request_id=row["request_id"],
            created_at=row["created_at"],
            prev_hash=bytes(row["prev_hash"]),
            signer=row["signer"],
            event_id=row["event_id"],
            app_sig=app_sig,
        )
        assert bytes(row["curr_hash"]) == recomputed
        expected_prev = bytes(row["curr_hash"])


@pytest.fixture
def audit_tenants():
    """Seed two isolated tenants with admin, developer, and auditor principals."""
    a_tid, b_tid = uuid.uuid4(), uuid.uuid4()
    actors: dict[str, dict] = {}

    specs = [
        ("a_admin", a_tid, "tenant_admin"),
        ("a_dev", a_tid, "developer"),
        ("a_auditor", a_tid, "auditor"),
        ("b_admin", b_tid, "tenant_admin"),
    ]

    with _connect(SUPERUSER) as su:
        su.execute(
            "INSERT INTO organizations (tenant_id, name) VALUES (%s, %s), (%s, %s)",
            (a_tid, f"chain-a-{a_tid}", b_tid, f"chain-b-{b_tid}"),
        )
        for label, tid, role in specs:
            uid, kid = uuid.uuid4(), uuid.uuid4()
            gen = generate_api_key()
            su.execute(
                "INSERT INTO users (user_id, tenant_id, email, role) VALUES (%s, %s, %s, %s)",
                (uid, tid, f"{label}-{uid}@chain.test", role),
            )
            su.execute(
                "INSERT INTO api_keys (key_id, tenant_id, user_id, key_prefix, key_hash) "
                "VALUES (%s, %s, %s, %s, %s)",
                (kid, tid, uid, gen.key_prefix, gen.key_hash),
            )
            actors[label] = {
                "tenant_id": tid,
                "user_id": uid,
                "key_id": kid,
                "raw_key": gen.raw_key,
                "key_prefix": gen.key_prefix,
                "role": role,
            }

    try:
        yield {"a_tid": a_tid, "b_tid": b_tid, **actors}
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM chain_head WHERE chain_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM vault_secrets WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM api_keys WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM users WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM organizations WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))


@pytest_asyncio.fixture
async def audit_api_client(monkeypatch):
    monkeypatch.setenv("VAULT_KEK_CURRENT_VERSION", "1")
    monkeypatch.setenv("VAULT_KEK_V1", KEK_V1_B64)
    init_key_provider()
    init_row_signing_key()
    await init_pool(min_size=1, max_size=4)
    transport = httpx.ASGITransport(app=app, client=("198.51.100.88", 55000))
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client
    finally:
        await close_pool()
        set_row_signing_key(None)
        set_key_provider(None)


# ------------------------------------ genesis, linking, DB == Python parity
def test_genesis_sequence_linking_and_db_equals_python_hash(app_conn, superuser_conn):
    tid = uuid.uuid4()
    app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(tid),))

    # Diverse cases: all NULL optional columns, empty string vs NULL vs '-',
    # pipe '|' and length-like tokens in user_agent, Turkish/emoji UTF-8, IPv4 & IPv6.
    samples = [
        ("READ", None, "10.0.0.1", None, None, None, None),
        ("WRITE", "", "10.0.0.2", "", uuid.uuid4(), uuid.uuid4(), uuid.uuid4()),
        ("WRITE", "-", "2001:db8::42", "-", uuid.uuid4(), None, uuid.uuid4()),
        (
            "POLICY_VIOLATION",
            "secret:αβγ|12:forged",
            "192.0.2.99",
            "Mozilla/5.0 | Kasa-İstemci 🔐 | a:b:c\nline2",
            uuid.uuid4(),
            uuid.uuid4(),
            uuid.uuid4(),
        ),
    ]

    for action, target, ip, ua, actor_id, key_id, req_id in samples:
        app_conn.execute(
            """
            INSERT INTO audit_logs (
                tenant_id, actor_id, api_key_id, action_type,
                target_resource, ip_address, user_agent, request_id
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            """,
            (tid, actor_id, key_id, action, target, ip, ua, req_id),
        )

    rows = _fetch_chain_rows(app_conn, tid)
    assert len(rows) == len(samples)
    _assert_chain_intact(rows, tid)


def test_pipe_delimiter_collision_prevented_in_both_python_and_db(superuser_conn):
    tid = uuid.uuid4()
    fixed_ts = datetime(2026, 12, 12, 1, 2, 3, 456789, tzinfo=timezone.utc)
    genesis = compute_genesis_hash(tid)

    # Under naive `|` concatenation (NULL -> ""), both records yield the exact same
    # middle substring: "res|10.0.0.1|ua|10.0.0.1|".
    rec_1 = dict(
        chain_id=tid,
        chain_seq=1,
        tenant_id=tid,
        actor_id=None,
        api_key_id=None,
        action_type="READ",
        target_resource="res|10.0.0.1|ua",
        ip_address="10.0.0.1",
        user_agent=None,
        request_id=None,
        created_at=fixed_ts,
        prev_hash=genesis,
    )
    rec_2 = dict(
        chain_id=tid,
        chain_seq=1,
        tenant_id=tid,
        actor_id=None,
        api_key_id=None,
        action_type="READ",
        target_resource="res",
        ip_address="10.0.0.1",
        user_agent="10.0.0.1|ua",  # wait: naive: "res" | "10.0.0.1" | "ua" vs "res|10.0.0.1" | "10.0.0.1" | ...
        request_id=None,
        created_at=fixed_ts,
        prev_hash=genesis,
    )
    # Construct an exact naive `|` collision pair across (target_resource, ip_address, user_agent):
    # Pair A: target_resource = "res|10.0.0.1", ip = "10.0.0.1", user_agent = "ua"
    #         naive -> "res|10.0.0.1" + "|" + "10.0.0.1" + "|" + "ua" = "res|10.0.0.1|10.0.0.1|ua"
    # Pair B: target_resource = "res",          ip = "10.0.0.1", user_agent = "10.0.0.1|ua"
    #         naive -> "res"          + "|" + "10.0.0.1" + "|" + "10.0.0.1|ua" = "res|10.0.0.1|10.0.0.1|ua"
    rec_1["target_resource"], rec_1["user_agent"] = "res|10.0.0.1", "ua"
    rec_2["target_resource"], rec_2["user_agent"] = "res", "10.0.0.1|ua"

    naive_1 = f"{rec_1['target_resource']}|{rec_1['ip_address']}|{rec_1['user_agent']}"
    naive_2 = f"{rec_2['target_resource']}|{rec_2['ip_address']}|{rec_2['user_agent']}"
    assert naive_1 == naive_2

    assert canonicalize_audit_record(**rec_1) != canonicalize_audit_record(**rec_2)
    py_hash_1 = compute_entry_hash(**rec_1)
    py_hash_2 = compute_entry_hash(**rec_2)
    assert py_hash_1 != py_hash_2

    # Verify PostgreSQL itself produces the exact distinct hashes on identical (tid, fixed_ts).
    superuser_conn.execute("SAVEPOINT sp_coll")
    db_hash_1 = bytes(
        superuser_conn.execute(
            """
            INSERT INTO audit_logs (tenant_id, action_type, target_resource, ip_address, user_agent, created_at)
            VALUES (%s, 'READ', %s, '10.0.0.1', %s, %s)
            RETURNING curr_hash
            """,
            (tid, rec_1["target_resource"], rec_1["user_agent"], fixed_ts),
        ).fetchone()[0]
    )
    superuser_conn.execute("ROLLBACK TO SAVEPOINT sp_coll")

    db_hash_2 = bytes(
        superuser_conn.execute(
            """
            INSERT INTO audit_logs (tenant_id, action_type, target_resource, ip_address, user_agent, created_at)
            VALUES (%s, 'READ', %s, '10.0.0.1', %s, %s)
            RETURNING curr_hash
            """,
            (tid, rec_2["target_resource"], rec_2["user_agent"], fixed_ts),
        ).fetchone()[0]
    )
    assert db_hash_1 == py_hash_1
    assert db_hash_2 == py_hash_2
    assert db_hash_1 != db_hash_2


# --------------------------- anti-forgery, chain isolation, month partitions
def test_app_cannot_forge_chain_columns_and_trigger_overwrites_superuser_forgeries(
    app_conn, superuser_conn
):
    tid = uuid.uuid4()
    app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(tid),))

    for col, literal in (
        ("created_at", "now() - interval '10 days'"),
        ("chain_seq", "777"),
        ("curr_hash", "'\\xdeadbeef'::bytea"),
        ("prev_hash", "'\\xcafebabe'::bytea"),
        ("chain_id", "gen_random_uuid()"),
    ):
        with pytest.raises(errors.InsufficientPrivilege):
            app_conn.execute("SAVEPOINT sp_forge")
            app_conn.execute(
                f"INSERT INTO audit_logs (tenant_id, action_type, ip_address, {col}) "
                f"VALUES (%s, 'READ', '10.0.0.1', {literal})",
                (tid,),
            )
        app_conn.execute("ROLLBACK TO SAVEPOINT sp_forge")

    # Even if superuser passes bogus chain_id, chain_seq, prev_hash, and curr_hash,
    # the BEFORE INSERT trigger unconditionally overwrites all four.
    forged_chain = uuid.uuid4()
    row = superuser_conn.execute(
        """
        INSERT INTO audit_logs (
            chain_id, tenant_id, chain_seq, action_type, ip_address, prev_hash, curr_hash
        )
        VALUES (%s, %s, 99999, 'ADMIN', '10.0.0.5', '\\xdead', '\\xbeef')
        RETURNING chain_id, chain_seq, prev_hash, curr_hash, created_at
        """,
        (forged_chain, tid),
    ).fetchone()

    chain_id, chain_seq, prev_hash, curr_hash, created_at = row
    assert chain_id == tid
    assert chain_seq == 1
    assert bytes(prev_hash) == compute_genesis_hash(tid)
    assert bytes(curr_hash) == compute_entry_hash(
        chain_id=tid,
        chain_seq=1,
        tenant_id=tid,
        actor_id=None,
        api_key_id=None,
        action_type="ADMIN",
        target_resource=None,
        ip_address="10.0.0.5",
        user_agent=None,
        request_id=None,
        created_at=created_at,
        prev_hash=bytes(prev_hash),
    )


def test_tenants_and_auth_fail_use_independent_chains_and_emit_notify(app_conn, superuser_conn):
    t1, t2 = uuid.uuid4(), uuid.uuid4()
    req_id = uuid.uuid4()

    superuser_conn.execute("LISTEN audit_events")
    superuser_conn.commit()

    try:
        app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(t1),))
        app_conn.execute(
            "INSERT INTO audit_logs (tenant_id, action_type, ip_address) VALUES (%s, 'READ', '10.1.0.1')",
            (t1,),
        )
        app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(t2),))
        app_conn.execute(
            "INSERT INTO audit_logs (tenant_id, action_type, ip_address) VALUES (%s, 'WRITE', '10.2.0.1')",
            (t2,),
        )
        auth_event_id = uuid.uuid4()
        signed_at = datetime.now(timezone.utc)
        auth_sig = sign_audit_row_fields(
            signed_at=signed_at,
            signer="api",
            event_id=auth_event_id,
            tenant_id=None,
            actor_id=None,
            api_key_id=None,
            action_type="AUTH_FAIL",
            target_resource="key_prefix:abcd1234",
            ip_address="203.0.113.9",
            user_agent="bad-bot/1.0",
            request_id=req_id,
        )
        app_conn.execute(
            "SELECT log_auth_failure('203.0.113.9', 'bad-bot/1.0', 'abcd1234', %s, %s, %s, %s)",
            (req_id, auth_sig, auth_event_id, signed_at),
        )
        app_conn.commit()

        notifies = list(superuser_conn.notifies(timeout=1.0, stop_after=1))
        assert len(notifies) >= 1
        assert notifies[0].channel == "audit_events"

        r1 = _fetch_chain_rows(superuser_conn, t1)
        r2 = _fetch_chain_rows(superuser_conn, t2)
        assert len(r1) == 1 and r1[0]["chain_seq"] == 1
        assert len(r2) == 1 and r2[0]["chain_seq"] == 1
        _assert_chain_intact(r1, t1)
        _assert_chain_intact(r2, t2)

        sys_row = superuser_conn.execute(
            """
            SELECT chain_id, tenant_id, action_type, target_resource, request_id
            FROM audit_logs
            WHERE request_id = %s
            """,
            (req_id,),
        ).fetchone()
        assert sys_row == (SYSTEM_CHAIN_ID, None, "AUTH_FAIL", "key_prefix:abcd1234", req_id)
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("UNLISTEN *")
            su.execute("DELETE FROM audit_logs WHERE tenant_id IN (%s, %s)", (t1, t2))
            su.execute("DELETE FROM chain_head WHERE chain_id IN (%s, %s)", (t1, t2))


def test_cross_month_partition_routing_preserves_single_continuous_chain(superuser_conn):
    tid = uuid.uuid4()
    prev_month_ts = superuser_conn.execute(
        "SELECT date_trunc('month', now()) - interval '10 days'"
    ).fetchone()[0]
    curr_month_ts = superuser_conn.execute("SELECT now()").fetchone()[0]

    superuser_conn.execute(
        """
        INSERT INTO audit_logs (tenant_id, action_type, ip_address, created_at)
        VALUES (%s, 'WRITE', '10.0.0.1', %s)
        """,
        (tid, prev_month_ts),
    )
    superuser_conn.execute(
        """
        INSERT INTO audit_logs (tenant_id, action_type, ip_address, created_at)
        VALUES (%s, 'READ', '10.0.0.1', %s)
        """,
        (tid, curr_month_ts),
    )

    rows = _fetch_chain_rows(superuser_conn, tid)
    assert len(rows) == 2
    assert rows[0]["part_name"] != rows[1]["part_name"]
    assert rows[0]["part_name"].startswith("audit_logs_20")
    assert rows[1]["part_name"].startswith("audit_logs_20")
    _assert_chain_intact(rows, tid)


# ------------------------------------------------ FastAPI end-to-end audits
@pytest.mark.asyncio
async def test_api_writes_read_logs_and_commits_failures_across_rollbacks(
    audit_api_client, audit_tenants
):
    a_tid = audit_tenants["a_tid"]
    b_tid = audit_tenants["b_tid"]
    a_admin = {"X-API-Key": audit_tenants["a_admin"]["raw_key"], "User-Agent": "TestSuite|F4"}
    a_dev = {"X-API-Key": audit_tenants["a_dev"]["raw_key"], "User-Agent": "DevClient"}
    b_admin = {"X-API-Key": audit_tenants["b_admin"]["raw_key"], "User-Agent": "ProberB"}

    # 1. Create 3 secrets in Tenant A -> 3 WRITE audit logs.
    created_ids: list[str] = []
    for i in range(3):
        r = await audit_api_client.post(
            "/v1/secrets",
            json={"secret_name": f"item_{i}", "plaintext": f"secret-{i}"},
            headers=a_admin,
        )
        assert r.status_code == 201
        assert uuid.UUID(r.headers["X-Request-ID"])
        created_ids.append(r.json()["secret_id"])

    # 2. Single GET -> 1 READ audit log matching X-Request-ID.
    single_get = await audit_api_client.get(f"/v1/secrets/{created_ids[0]}", headers=a_admin)
    assert single_get.status_code == 200
    single_req_id = uuid.UUID(single_get.headers["X-Request-ID"])

    # 3. List GET -> metadata only, so no READ audit log.
    list_get = await audit_api_client.get("/v1/secrets?limit=2&offset=0", headers=a_admin)
    assert list_get.status_code == 200
    assert len(list_get.json()) == 2
    list_req_id = uuid.UUID(list_get.headers["X-Request-ID"])

    # 4. Invalid API key -> 401 AND committed AUTH_FAIL on SYSTEM chain (visible from fresh conn).
    bad_auth = await audit_api_client.get(
        "/v1/whoami",
        headers={"X-API-Key": "zt_badc0ffe_wrongsecret", "User-Agent": "Attacker|Bot"},
    )
    assert bad_auth.status_code == 401
    bad_auth_req_id = uuid.UUID(bad_auth.headers["X-Request-ID"])

    # 5. Cross-tenant BOLA probe: Tenant B GETs Tenant A's real secret -> 404 + committed POLICY_VIOLATION.
    bola_resp = await audit_api_client.get(f"/v1/secrets/{created_ids[0]}", headers=b_admin)
    assert bola_resp.status_code == 404
    bola_req_id = uuid.UUID(bola_resp.headers["X-Request-ID"])

    # Harmless missing UUID -> same 404 body, NO POLICY_VIOLATION logged.
    missing_resp = await audit_api_client.get(f"/v1/secrets/{uuid.uuid4()}", headers=b_admin)
    assert missing_resp.status_code == 404
    assert missing_resp.json() == bola_resp.json()
    missing_req_id = uuid.UUID(missing_resp.headers["X-Request-ID"])

    # 6. Unauthorized role: developer tries DELETE -> 403 + committed POLICY_VIOLATION.
    rbac_resp = await audit_api_client.delete(f"/v1/secrets/{created_ids[0]}", headers=a_dev)
    assert rbac_resp.status_code == 403
    rbac_req_id = uuid.UUID(rbac_resp.headers["X-Request-ID"])

    # 7. Tampered ciphertext -> 500 + committed ADMIN (`integrity:<secret_id>`) entry.
    with _connect(SUPERUSER) as su:
        su.execute(
            "UPDATE vault_secrets SET auth_tag = '\\x00000000000000000000000000000000' "
            "WHERE secret_id = %s",
            (created_ids[2],),
        )
    tamper_resp = await audit_api_client.get(f"/v1/secrets/{created_ids[2]}", headers=a_admin)
    assert tamper_resp.status_code == 500
    tamper_req_id = uuid.UUID(tamper_resp.headers["X-Request-ID"])

    # Verify every committed log from a brand-new independent DB connection.
    with _connect(SUPERUSER) as check_conn:
        single_reads = check_conn.execute(
            "SELECT action_type, target_resource FROM audit_logs WHERE request_id = %s",
            (single_req_id,),
        ).fetchall()
        assert single_reads == [("READ", created_ids[0])]

        list_reads = check_conn.execute(
            "SELECT action_type, target_resource FROM audit_logs "
            "WHERE request_id = %s ORDER BY chain_seq",
            (list_req_id,),
        ).fetchall()
        assert list_reads == []

        auth_fail_rows = check_conn.execute(
            "SELECT chain_id, tenant_id, action_type, target_resource FROM audit_logs "
            "WHERE request_id = %s",
            (bad_auth_req_id,),
        ).fetchall()
        assert auth_fail_rows == [
            (SYSTEM_CHAIN_ID, None, "AUTH_FAIL", "key_prefix:badc0ffe")
        ]

        bola_rows = check_conn.execute(
            "SELECT tenant_id, action_type, target_resource FROM audit_logs WHERE request_id = %s",
            (bola_req_id,),
        ).fetchall()
        assert bola_rows == [(b_tid, "POLICY_VIOLATION", created_ids[0])]

        missing_rows = check_conn.execute(
            "SELECT count(*) FROM audit_logs WHERE request_id = %s",
            (missing_req_id,),
        ).fetchone()[0]
        assert missing_rows == 0

        rbac_rows = check_conn.execute(
            "SELECT tenant_id, action_type, target_resource FROM audit_logs WHERE request_id = %s",
            (rbac_req_id,),
        ).fetchall()
        assert rbac_rows == [
            (a_tid, "POLICY_VIOLATION", f"DELETE /v1/secrets/{created_ids[0]}")
        ]

        integrity_rows = check_conn.execute(
            "SELECT tenant_id, action_type, target_resource FROM audit_logs WHERE request_id = %s",
            (tamper_req_id,),
        ).fetchall()
        assert integrity_rows == [(a_tid, "ADMIN", f"integrity:{created_ids[2]}")]

        # Both Tenant A's and Tenant B's hash chains remain 100% cryptographically valid.
        a_chain = _fetch_chain_rows(check_conn, a_tid)
        b_chain = _fetch_chain_rows(check_conn, b_tid)
        assert len(a_chain) == 3 + 1 + 1 + 1  # 3 WRITE + 1 READ + 1 RBAC + 1 ADMIN
        assert len(b_chain) == 1
        _assert_chain_intact(a_chain, a_tid)
        _assert_chain_intact(b_chain, b_tid)
