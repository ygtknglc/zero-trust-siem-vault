"""F2 tenant isolation (RLS), pool context hygiene, and API key authentication tests."""
import os
import uuid

import httpx
import psycopg
import pytest
import pytest_asyncio
from fastapi import Depends
from psycopg import errors

from app.core.db import build_pool, close_pool, init_pool, tenant_transaction
from app.core.security import (
    Principal,
    generate_api_key,
    hash_api_key,
    parse_api_key_prefix,
    require_role,
    verify_api_key_hash,
)
from app.main import app
from conftest import SUPERUSER, _connect

RLS_TABLES = ("organizations", "users", "api_keys", "vault_secrets", "audit_logs")


@pytest.fixture
def two_tenants():
    """Seed two isolated tenants (A and B), each with user, API key, secret, and audit log."""
    a_tid, b_tid = uuid.uuid4(), uuid.uuid4()
    a_uid, b_uid = uuid.uuid4(), uuid.uuid4()
    a_kid, b_kid = uuid.uuid4(), uuid.uuid4()
    a_sid, b_sid = uuid.uuid4(), uuid.uuid4()

    a_key = generate_api_key()
    b_key = generate_api_key()

    with _connect(SUPERUSER) as su:
        for tid, name in ((a_tid, f"acme-{a_tid}"), (b_tid, f"globex-{b_tid}")):
            su.execute(
                "INSERT INTO organizations (tenant_id, name) VALUES (%s, %s)",
                (tid, name),
            )

        su.execute(
            "INSERT INTO users (user_id, tenant_id, email, role) VALUES (%s, %s, %s, 'tenant_admin')",
            (a_uid, a_tid, f"admin@{a_tid}.test"),
        )
        su.execute(
            "INSERT INTO users (user_id, tenant_id, email, role) VALUES (%s, %s, %s, 'developer')",
            (b_uid, b_tid, f"dev@{b_tid}.test"),
        )

        su.execute(
            """
            INSERT INTO api_keys (key_id, tenant_id, user_id, key_prefix, key_hash)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (a_kid, a_tid, a_uid, a_key.key_prefix, a_key.key_hash),
        )
        su.execute(
            """
            INSERT INTO api_keys (key_id, tenant_id, user_id, key_prefix, key_hash)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (b_kid, b_tid, b_uid, b_key.key_prefix, b_key.key_hash),
        )

        for sid, tid, uid, label in (
            (a_sid, a_tid, a_uid, "secret_a"),
            (b_sid, b_tid, b_uid, "secret_b"),
        ):
            su.execute(
                """
                INSERT INTO vault_secrets (
                    secret_id, tenant_id, secret_name, ciphertext, iv_nonce,
                    auth_tag, wrapped_dek, dek_nonce, key_version, created_by
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, 1, %s)
                """,
                (
                    sid,
                    tid,
                    label,
                    b"cipher",
                    b"0123456789ab",
                    b"0123456789abcdef",
                    b"wrapped",
                    b"0123456789ab",
                    uid,
                ),
            )

        a_log_id = su.execute(
            """
            INSERT INTO audit_logs (
                chain_id, tenant_id, chain_seq, actor_id, api_key_id,
                action_type, target_resource, ip_address, prev_hash, curr_hash
            )
            VALUES (%s, %s, 1, %s, %s, 'READ', 'secret_a', '10.0.0.1', '\\x00', '\\x01')
            RETURNING log_id
            """,
            (a_tid, a_tid, a_uid, a_kid),
        ).fetchone()[0]
        b_log_id = su.execute(
            """
            INSERT INTO audit_logs (
                chain_id, tenant_id, chain_seq, actor_id, api_key_id,
                action_type, target_resource, ip_address, prev_hash, curr_hash
            )
            VALUES (%s, %s, 1, %s, %s, 'READ', 'secret_b', '10.0.0.2', '\\x00', '\\x02')
            RETURNING log_id
            """,
            (b_tid, b_tid, b_uid, b_kid),
        ).fetchone()[0]

    data = {
        "a": {
            "tenant_id": a_tid,
            "user_id": a_uid,
            "key_id": a_kid,
            "secret_id": a_sid,
            "log_id": a_log_id,
            "raw_key": a_key.raw_key,
            "key_prefix": a_key.key_prefix,
            "role": "tenant_admin",
        },
        "b": {
            "tenant_id": b_tid,
            "user_id": b_uid,
            "key_id": b_kid,
            "secret_id": b_sid,
            "log_id": b_log_id,
            "raw_key": b_key.raw_key,
            "key_prefix": b_key.key_prefix,
            "role": "developer",
        },
    }
    try:
        yield data
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM vault_secrets WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM api_keys WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM users WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))
            su.execute("DELETE FROM organizations WHERE tenant_id IN (%s, %s)", (a_tid, b_tid))


@pytest_asyncio.fixture
async def api_pool():
    """Initialize and close the FastAPI async connection pool within the test's event loop."""
    pool = await init_pool(min_size=1, max_size=4)
    try:
        yield pool
    finally:
        await close_pool()


def _set_tenant(conn: psycopg.Connection, tenant_id: uuid.UUID) -> None:
    conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(tenant_id),))


# ------------------------------------------------------- RLS catalog checks
def test_rls_and_force_rls_enabled_on_all_tenant_tables(superuser_conn):
    expected_rls_tables = (*RLS_TABLES, "security_alerts")
    rows = superuser_conn.execute(
        """
        SELECT relname, relrowsecurity, relforcerowsecurity
        FROM pg_class
        WHERE relnamespace = 'public'::regnamespace
          AND relname = ANY(%s)
        """,
        (list(expected_rls_tables),),
    ).fetchall()
    flags = {name: (rls, force) for name, rls, force in rows}
    assert set(flags.keys()) == set(expected_rls_tables)
    for table in expected_rls_tables:
        assert flags[table] == (True, True), f"{table} must have ENABLE + FORCE RLS"


def test_siem_has_zero_rls_policies_on_vault_secrets(superuser_conn):
    rows = superuser_conn.execute(
        """
        SELECT policyname
        FROM pg_policies
        WHERE schemaname = 'public'
          AND tablename = 'vault_secrets'
          AND 'siem_worker_role' = ANY(roles)
        """
    ).fetchall()
    assert rows == []


# -------------------------------------------- tenant isolation & default deny
def test_unset_context_sees_zero_rows(app_conn, two_tenants):
    for table in RLS_TABLES:
        count = app_conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        assert count == 0, f"Unset tenant context leaked rows from {table}"


def test_empty_string_context_sees_zero_rows(app_conn, two_tenants):
    app_conn.execute("SELECT set_config('app.current_tenant_id', '', true)")
    for table in RLS_TABLES:
        count = app_conn.execute(f"SELECT count(*) FROM {table}").fetchone()[0]
        assert count == 0


def test_tenant_a_cannot_read_update_or_delete_tenant_b_rows(app_conn, superuser_conn, two_tenants):
    a, b = two_tenants["a"], two_tenants["b"]
    _set_tenant(app_conn, a["tenant_id"])

    # SELECT sees only Tenant A rows, never Tenant B rows.
    for table in RLS_TABLES:
        rows = app_conn.execute(f"SELECT DISTINCT tenant_id FROM {table}").fetchall()
        assert rows == [(a["tenant_id"],)], f"Cross-tenant read leak on {table}"

    # UPDATE and DELETE targeting Tenant B's vault_secrets affect 0 rows.
    upd = app_conn.execute(
        "UPDATE vault_secrets SET secret_name = 'hijacked' WHERE secret_id = %s",
        (b["secret_id"],),
    )
    assert upd.rowcount == 0

    dele = app_conn.execute(
        "DELETE FROM vault_secrets WHERE secret_id = %s",
        (b["secret_id"],),
    )
    assert dele.rowcount == 0

    # Confirm via superuser that Tenant B's secret was untouched.
    b_name = superuser_conn.execute(
        "SELECT secret_name FROM vault_secrets WHERE secret_id = %s",
        (b["secret_id"],),
    ).fetchone()[0]
    assert b_name == "secret_b"


def test_insert_with_foreign_tenant_id_triggers_with_check_error(app_conn, two_tenants):
    a, b = two_tenants["a"], two_tenants["b"]
    _set_tenant(app_conn, a["tenant_id"])

    statements = [
        (
            """
            INSERT INTO vault_secrets (
                tenant_id, secret_name, ciphertext, iv_nonce, auth_tag,
                wrapped_dek, dek_nonce, key_version
            )
            VALUES (%s, 'forged', %s, %s, %s, %s, %s, 1)
            """,
            (b["tenant_id"], b"c", b"0123456789ab", b"0123456789abcdef", b"w", b"0123456789ab"),
        ),
        (
            "INSERT INTO users (tenant_id, email, role) VALUES (%s, 'forged@b.test', 'developer')",
            (b["tenant_id"],),
        ),
        (
            """
            INSERT INTO api_keys (tenant_id, user_id, key_prefix, key_hash)
            VALUES (%s, %s, 'forged01', %s)
            """,
            (b["tenant_id"], b["user_id"], "f" * 64),
        ),
        (
            """
            INSERT INTO audit_logs (
                chain_id, tenant_id, chain_seq, action_type, ip_address, prev_hash, curr_hash
            )
            VALUES (%s, %s, 99, 'WRITE', '10.0.0.9', '\\x00', '\\x01')
            """,
            (b["tenant_id"], b["tenant_id"]),
        ),
    ]

    for sql, params in statements:
        with pytest.raises(errors.InsufficientPrivilege) as exc_info:
            app_conn.execute("SAVEPOINT sp_check")
            app_conn.execute(sql, params)
        assert "row-level security policy" in str(exc_info.value)
        app_conn.execute("ROLLBACK TO SAVEPOINT sp_check")


# ----------------------------------------------------- pool context hygiene
@pytest.mark.asyncio
async def test_tenant_transaction_does_not_leak_context_in_pool(two_tenants):
    a = two_tenants["a"]
    # max_size=1 guarantees the exact same physical PostgreSQL backend is reused.
    single_pool = build_pool(min_size=1, max_size=1)
    await single_pool.open(wait=True)
    try:
        async with tenant_transaction(a["tenant_id"], pool=single_pool) as conn:
            pid_inside = (await (await conn.execute("SELECT pg_backend_pid()")).fetchone())[0]
            setting_inside = (
                await (
                    await conn.execute("SELECT current_setting('app.current_tenant_id', true)")
                ).fetchone()
            )[0]
            visible_inside = (
                await (await conn.execute("SELECT count(*) FROM vault_secrets")).fetchone()
            )[0]
            assert setting_inside == str(a["tenant_id"])
            assert visible_inside == 1

        # Re-borrow the same connection after commit: context MUST be empty.
        async with single_pool.connection() as reused_conn:
            pid_after = (
                await (await reused_conn.execute("SELECT pg_backend_pid()")).fetchone()
            )[0]
            setting_after = (
                await (
                    await reused_conn.execute(
                        "SELECT current_setting('app.current_tenant_id', true)"
                    )
                ).fetchone()
            )[0]
            visible_after = (
                await (await reused_conn.execute("SELECT count(*) FROM vault_secrets")).fetchone()
            )[0]
            assert pid_after == pid_inside
            assert setting_after in ("", None)
            assert visible_after == 0

        # Also verify rollback cleans up the setting when an exception aborts the block.
        with pytest.raises(RuntimeError, match="simulated failure"):
            async with tenant_transaction(a["tenant_id"], pool=single_pool) as conn:
                raise RuntimeError("simulated failure")

        async with single_pool.connection() as reused_after_err:
            setting_err = (
                await (
                    await reused_after_err.execute(
                        "SELECT current_setting('app.current_tenant_id', true)"
                    )
                ).fetchone()
            )[0]
            assert setting_err in ("", None)
    finally:
        await single_pool.close()


# -------------------------------------------- direct partition table access
def test_app_cannot_access_audit_partition_tables_directly(app_conn, superuser_conn, two_tenants):
    current_part = superuser_conn.execute(
        "SELECT format('audit_logs_%s', to_char(now(), 'YYYY_MM'))"
    ).fetchone()[0]

    _set_tenant(app_conn, two_tenants["a"]["tenant_id"])
    for part in (current_part, "audit_logs_default"):
        with pytest.raises(errors.InsufficientPrivilege):
            app_conn.execute("SAVEPOINT sp_part")
            app_conn.execute(f"SELECT * FROM {part}")
        app_conn.execute("ROLLBACK TO SAVEPOINT sp_part")

        with pytest.raises(errors.InsufficientPrivilege):
            app_conn.execute("SAVEPOINT sp_part")
            app_conn.execute(
                f"""
                INSERT INTO {part} (
                    chain_id, tenant_id, chain_seq, action_type, ip_address, prev_hash, curr_hash
                )
                VALUES (gen_random_uuid(), gen_random_uuid(), 1, 'READ', '10.0.0.1', '\\x00', '\\x01')
                """
            )
        app_conn.execute("ROLLBACK TO SAVEPOINT sp_part")


# ------------------------------------------------ SIEM & Auditor RLS checks
def test_siem_sees_all_tenants_can_revoke_cross_tenant_and_cannot_see_secrets(
    siem_conn, two_tenants
):
    a, b = two_tenants["a"], two_tenants["b"]
    pair = (a["tenant_id"], b["tenant_id"])

    for table in ("organizations", "users", "api_keys", "audit_logs"):
        seen = {
            row[0]
            for row in siem_conn.execute(
                f"SELECT DISTINCT tenant_id FROM {table} WHERE tenant_id IN (%s, %s)",
                pair,
            ).fetchall()
        }
        assert seen == {a["tenant_id"], b["tenant_id"]}, f"SIEM missed tenant rows in {table}"

    # Revocation UPDATE works across both tenants without any tenant context set.
    cur_user = siem_conn.execute(
        """
        UPDATE users
        SET is_revoked = true, revoked_at = now(), revoked_reason = 'SIEM_TEST'
        WHERE user_id = %s
        """,
        (b["user_id"],),
    )
    assert cur_user.rowcount == 1

    cur_key = siem_conn.execute(
        """
        UPDATE api_keys
        SET is_revoked = true, revoked_at = now(), revoked_reason = 'SIEM_TEST'
        WHERE key_id = %s
        """,
        (a["key_id"],),
    )
    assert cur_key.rowcount == 1
    siem_conn.rollback()

    with pytest.raises(errors.InsufficientPrivilege):
        siem_conn.execute("SELECT * FROM vault_secrets")
    siem_conn.rollback()


def test_auditor_sees_only_current_tenant_audit_logs(auditor_conn, two_tenants):
    a, b = two_tenants["a"], two_tenants["b"]

    # Default deny without context.
    assert auditor_conn.execute("SELECT count(*) FROM audit_logs").fetchone()[0] == 0

    _set_tenant(auditor_conn, a["tenant_id"])
    rows = auditor_conn.execute("SELECT DISTINCT tenant_id FROM audit_logs").fetchall()
    assert rows == [(a["tenant_id"],)]
    assert (
        auditor_conn.execute(
            "SELECT count(*) FROM audit_logs WHERE tenant_id = %s", (b["tenant_id"],)
        ).fetchone()[0]
        == 0
    )


def test_security_alerts_rls_isolates_auditor_and_allows_siem(
    auditor_conn, siem_conn, two_tenants
):
    a_tid = two_tenants["a"]["tenant_id"]
    b_tid = two_tenants["b"]["tenant_id"]
    rule_id = f"TEST_RULE_{uuid.uuid4().hex[:8]}"
    a_alert, b_alert, sys_alert = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()

    with _connect(SUPERUSER) as su:
        su.execute(
            "INSERT INTO detection_rules (rule_id, severity) VALUES (%s, 'HIGH')",
            (rule_id,),
        )
        for aid, tid, key in (
            (a_alert, a_tid, f"dedup-a-{a_alert}"),
            (b_alert, b_tid, f"dedup-b-{b_alert}"),
            (sys_alert, None, f"dedup-sys-{sys_alert}"),
        ):
            su.execute(
                """
                INSERT INTO security_alerts (alert_id, rule_id, tenant_id, severity, dedup_key)
                VALUES (%s, %s, %s, 'HIGH', %s)
                """,
                (aid, rule_id, tid, key),
            )

    try:
        # Unset context: auditor sees zero alerts.
        assert (
            auditor_conn.execute(
                "SELECT count(*) FROM security_alerts WHERE rule_id = %s", (rule_id,)
            ).fetchone()[0]
            == 0
        )

        # Tenant A context: auditor sees ONLY Tenant A's alert (not Tenant B, not NULL/system).
        _set_tenant(auditor_conn, a_tid)
        seen_by_auditor = [
            r[0]
            for r in auditor_conn.execute(
                "SELECT alert_id FROM security_alerts WHERE rule_id = %s", (rule_id,)
            ).fetchall()
        ]
        assert seen_by_auditor == [a_alert]

        # SIEM sees all three alerts (Tenant A, Tenant B, and NULL/system) and can update status.
        seen_by_siem = {
            r[0]
            for r in siem_conn.execute(
                "SELECT alert_id FROM security_alerts WHERE rule_id = %s", (rule_id,)
            ).fetchall()
        }
        assert seen_by_siem == {a_alert, b_alert, sys_alert}

        upd = siem_conn.execute(
            "UPDATE security_alerts SET status = 'ACK' WHERE alert_id = %s",
            (b_alert,),
        )
        assert upd.rowcount == 1
        siem_conn.rollback()
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM security_alerts WHERE rule_id = %s", (rule_id,))
            su.execute("DELETE FROM detection_rules WHERE rule_id = %s", (rule_id,))


def test_lookup_api_key_denied_for_siem_and_auditor(siem_conn, auditor_conn, app_conn, two_tenants):
    prefix = two_tenants["a"]["key_prefix"]

    # Allowed for vault_app_role even with no tenant context set.
    row = app_conn.execute("SELECT key_id FROM lookup_api_key(%s)", (prefix,)).fetchone()
    assert row == (two_tenants["a"]["key_id"],)

    for conn in (siem_conn, auditor_conn):
        with pytest.raises(errors.InsufficientPrivilege):
            conn.execute("SELECT * FROM lookup_api_key(%s)", (prefix,))
        conn.rollback()


# -------------------------------------------------- API key crypto & FastAPI
def test_api_key_generation_and_constant_time_hash_helpers():
    generated = generate_api_key()
    assert generated.raw_key.startswith(f"zt_{generated.key_prefix}_")
    assert len(generated.key_prefix) == 8
    assert parse_api_key_prefix(generated.raw_key) == generated.key_prefix
    assert verify_api_key_hash(generated.raw_key, generated.key_hash) is True
    assert verify_api_key_hash(generated.raw_key + "x", generated.key_hash) is False
    assert parse_api_key_prefix("invalid_key") is None
    assert parse_api_key_prefix("zt_short_secret") is None
    assert len(hash_api_key(generated.raw_key)) == 64


@pytest.mark.asyncio
async def test_fastapi_health_and_auth_matrix(api_pool, two_tenants):
    a, b = two_tenants["a"], two_tenants["b"]
    transport = httpx.ASGITransport(app=app, client=("198.51.100.10", 51000))

    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        # Health endpoint requires no auth.
        health_resp = await client.get("/health")
        assert health_resp.status_code == 200
        assert health_resp.json() == {"status": "ok"}

        # Valid API key -> 200 with authenticated principal.
        ok_resp = await client.get("/v1/whoami", headers={"X-API-Key": a["raw_key"]})
        assert ok_resp.status_code == 200
        assert ok_resp.json() == {
            "key_id": str(a["key_id"]),
            "tenant_id": str(a["tenant_id"]),
            "user_id": str(a["user_id"]),
            "role": "tenant_admin",
        }

        # Missing, malformed, unknown prefix, and wrong secret all return opaque 401.
        missing_resp = await client.get("/v1/whoami")
        malformed_resp = await client.get("/v1/whoami", headers={"X-API-Key": "not-a-valid-key"})
        unknown_resp = await client.get(
            "/v1/whoami", headers={"X-API-Key": "zt_deadbeef_00112233445566778899"}
        )
        wrong_secret_resp = await client.get(
            "/v1/whoami", headers={"X-API-Key": f"zt_{a['key_prefix']}_wrongsecret"}
        )

        # Revoked API key -> 401.
        with _connect(SUPERUSER) as su:
            su.execute("UPDATE api_keys SET is_revoked = true WHERE key_id = %s", (a["key_id"],))
        revoked_key_resp = await client.get("/v1/whoami", headers={"X-API-Key": a["raw_key"]})

        # Active API key whose user is revoked -> 401.
        with _connect(SUPERUSER) as su:
            su.execute("UPDATE users SET is_revoked = true WHERE user_id = %s", (b["user_id"],))
        revoked_user_resp = await client.get("/v1/whoami", headers={"X-API-Key": b["raw_key"]})

        failure_responses = [
            missing_resp,
            malformed_resp,
            unknown_resp,
            wrong_secret_resp,
            revoked_key_resp,
            revoked_user_resp,
        ]
        for resp in failure_responses:
            assert resp.status_code == 401
        # Every 401 detail must be identical so no oracle leaks why auth failed.
        details = {resp.json()["detail"] for resp in failure_responses}
        assert len(details) == 1


@pytest.mark.asyncio
async def test_blocked_ip_returns_403_even_with_valid_key(api_pool, two_tenants):
    a = two_tenants["a"]
    blocked_ip = "203.0.113.77"
    expired_ip = "203.0.113.78"

    with _connect(SUPERUSER) as su:
        su.execute(
            "INSERT INTO blocked_ips (ip_address, reason, blocked_until) "
            "VALUES (%s, 'brute_force', now() + interval '10 minutes')",
            (blocked_ip,),
        )
        su.execute(
            "INSERT INTO blocked_ips (ip_address, reason, blocked_until) "
            "VALUES (%s, 'expired_block', now() - interval '10 minutes')",
            (expired_ip,),
        )

    try:
        blocked_transport = httpx.ASGITransport(app=app, client=(blocked_ip, 52000))
        async with httpx.AsyncClient(
            transport=blocked_transport, base_url="http://testserver"
        ) as blocked_client:
            resp = await blocked_client.get("/v1/whoami", headers={"X-API-Key": a["raw_key"]})
            assert resp.status_code == 403

        expired_transport = httpx.ASGITransport(app=app, client=(expired_ip, 52001))
        async with httpx.AsyncClient(
            transport=expired_transport, base_url="http://testserver"
        ) as expired_client:
            resp = await expired_client.get("/v1/whoami", headers={"X-API-Key": a["raw_key"]})
            assert resp.status_code == 200
    finally:
        with _connect(SUPERUSER) as su:
            su.execute(
                "DELETE FROM blocked_ips WHERE ip_address IN (%s, %s)",
                (blocked_ip, expired_ip),
            )


@pytest.mark.asyncio
async def test_require_role_dependency_enforces_rbac(api_pool, two_tenants):
    route_path = "/_test/admin-only"
    if not any(getattr(r, "path", None) == route_path for r in app.routes):

        @app.get(route_path)
        async def _admin_only(
            principal: Principal = Depends(require_role("tenant_admin")),
        ) -> dict[str, str]:
            return {"role": principal.role}

    transport = httpx.ASGITransport(app=app, client=("198.51.100.25", 53000))
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        admin_resp = await client.get(route_path, headers={"X-API-Key": two_tenants["a"]["raw_key"]})
        assert admin_resp.status_code == 200

        dev_resp = await client.get(route_path, headers={"X-API-Key": two_tenants["b"]["raw_key"]})
        assert dev_resp.status_code == 403


def test_live_docker_api_container_responds(two_tenants):
    api_port = os.getenv("API_PORT", "8000")
    base = f"http://127.0.0.1:{api_port}"
    try:
        with httpx.Client(base_url=base, timeout=2.0) as client:
            health = client.get("/health")
            assert health.status_code == 200
            resp = client.get("/v1/whoami", headers={"X-API-Key": two_tenants["a"]["raw_key"]})
            assert resp.status_code == 200
            assert resp.json()["tenant_id"] == str(two_tenants["a"]["tenant_id"])
    except httpx.TransportError as exc:
        pytest.skip(f"Live Docker API container not reachable at {base}: {exc}")
