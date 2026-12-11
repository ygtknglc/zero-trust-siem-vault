"""F1 role / privilege tests (no RLS or triggers yet; those come in later phases)."""
import uuid

import psycopg
import pytest
from psycopg import errors

AUDIT_INSERT = """
INSERT INTO audit_logs (tenant_id, action_type, ip_address)
VALUES (%s, 'READ', '10.0.0.1')
"""


def assert_denied(conn, sql, params=None):
    with pytest.raises(errors.InsufficientPrivilege):
        conn.execute(sql, params)
    conn.rollback()


# ------------------------------------------------------------ vault_app_role
def test_app_can_insert_and_select_audit_logs(app_conn):
    t = uuid.uuid4()
    app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(t),))
    app_conn.execute(AUDIT_INSERT, (t,))
    row = app_conn.execute("SELECT count(*) FROM audit_logs WHERE chain_id = %s", (t,)).fetchone()
    assert row[0] == 1


def test_app_audit_logs_insert_is_column_restricted(app_conn):
    t = uuid.uuid4()
    app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(t),))
    forbidden_cols = [
        ("created_at", "now()"),
        ("chain_id", "gen_random_uuid()"),
        ("chain_seq", "1"),
        ("prev_hash", "'\\x00'::bytea"),
        ("curr_hash", "'\\x01'::bytea"),
    ]
    for col, expr in forbidden_cols:
        with pytest.raises(errors.InsufficientPrivilege):
            app_conn.execute("SAVEPOINT sp_col")
            app_conn.execute(
                f"INSERT INTO audit_logs (tenant_id, action_type, ip_address, {col}) "
                f"VALUES (%s, 'READ', '10.0.0.1', {expr})",
                (t,),
            )
        app_conn.execute("ROLLBACK TO SAVEPOINT sp_col")


def test_app_cannot_update_audit_logs(app_conn):
    assert_denied(app_conn, "UPDATE audit_logs SET user_agent = 'x'")


def test_app_cannot_delete_audit_logs(app_conn):
    assert_denied(app_conn, "DELETE FROM audit_logs")


def test_app_cannot_truncate_audit_logs(app_conn):
    assert_denied(app_conn, "TRUNCATE audit_logs")


def test_app_has_no_access_to_chain_head(app_conn):
    for sql in ("SELECT * FROM chain_head",
                "INSERT INTO chain_head (chain_id, last_seq, last_hash) VALUES (gen_random_uuid(), 0, '\\x00')",
                "UPDATE chain_head SET last_seq = 0",
                "DELETE FROM chain_head"):
        assert_denied(app_conn, sql)


def test_app_has_full_crud_on_vault_secrets(app_conn):
    # Privilege check only: a never-matching WHERE avoids needing rows.
    for sql in ("SELECT 1 FROM vault_secrets WHERE false",
                "UPDATE vault_secrets SET key_version = 1 WHERE false",
                "DELETE FROM vault_secrets WHERE false"):
        app_conn.execute(sql)


def test_app_cannot_modify_users_api_keys_or_blocked_ips(app_conn):
    assert_denied(app_conn, "UPDATE users SET is_revoked = true")
    assert_denied(app_conn, "DELETE FROM users")
    assert_denied(app_conn, "UPDATE api_keys SET is_revoked = true")
    assert_denied(app_conn, "INSERT INTO blocked_ips (ip_address) VALUES ('10.0.0.9')")
    app_conn.execute("SELECT * FROM blocked_ips")  # SELECT is allowed


def test_app_cannot_touch_siem_tables(app_conn):
    assert_denied(app_conn, "SELECT * FROM security_alerts")
    assert_denied(app_conn, "SELECT * FROM chain_anchors")
    assert_denied(app_conn, "SELECT * FROM detection_rules")


# ---------------------------------------------------------- siem_worker_role
def test_siem_can_update_only_revocation_columns(siem_conn, tenant_user):
    uid = tenant_user["user_id"]
    cur = siem_conn.execute(
        "UPDATE users SET is_revoked = true, revoked_at = now(), revoked_reason = 'test' "
        "WHERE user_id = %s", (uid,))
    assert cur.rowcount == 1
    siem_conn.rollback()

    assert_denied(siem_conn, "UPDATE users SET email = 'x@y.z' WHERE user_id = %s", (uid,))
    assert_denied(siem_conn, "UPDATE users SET role = 'tenant_admin' WHERE user_id = %s", (uid,))
    assert_denied(siem_conn, "UPDATE users SET tenant_id = gen_random_uuid() WHERE user_id = %s", (uid,))


def test_siem_api_keys_column_level_update(siem_conn):
    siem_conn.execute(
        "UPDATE api_keys SET is_revoked = true, revoked_at = now(), revoked_reason = 'r' WHERE false")
    assert_denied(siem_conn, "UPDATE api_keys SET key_hash = 'x' WHERE false")
    assert_denied(siem_conn, "UPDATE api_keys SET key_prefix = 'x' WHERE false")


def test_siem_cannot_delete_or_insert_users_and_keys(siem_conn):
    assert_denied(siem_conn, "DELETE FROM users")
    assert_denied(siem_conn, "DELETE FROM api_keys")
    assert_denied(siem_conn, "INSERT INTO users (tenant_id, email, role) VALUES (gen_random_uuid(), 'a@b.c', 'auditor')")


def test_siem_cannot_see_vault_secrets_or_chain_head(siem_conn):
    assert_denied(siem_conn, "SELECT * FROM vault_secrets")
    assert_denied(siem_conn, "SELECT * FROM chain_head")


def test_siem_audit_logs_is_read_only(siem_conn):
    siem_conn.execute("SELECT count(*) FROM audit_logs")
    assert_denied(siem_conn, "INSERT INTO audit_logs (chain_id, chain_seq, action_type, ip_address, prev_hash, curr_hash) "
                             "VALUES (gen_random_uuid(), 1, 'READ', '10.0.0.1', '\\x00', '\\x01')")
    assert_denied(siem_conn, "UPDATE audit_logs SET user_agent = 'x'")
    assert_denied(siem_conn, "DELETE FROM audit_logs")


def test_siem_alerts_anchors_blocklist_privileges(siem_conn):
    siem_conn.execute("SELECT * FROM security_alerts")
    siem_conn.execute("SELECT * FROM detection_rules")
    siem_conn.execute("SELECT * FROM organizations")
    siem_conn.execute("UPDATE security_alerts SET status = 'CLOSED' WHERE false")
    siem_conn.execute("UPDATE blocked_ips SET reason = 'x' WHERE false")
    siem_conn.execute("INSERT INTO chain_anchors (chain_id, chain_seq, curr_hash, signature) "
                      "VALUES (gen_random_uuid(), 1, '\\x00', '\\x01')")
    assert_denied(siem_conn, "UPDATE chain_anchors SET chain_seq = 2")
    assert_denied(siem_conn, "DELETE FROM chain_anchors")
    assert_denied(siem_conn, "DELETE FROM security_alerts")


# ----------------------------------------------------------- auditor_ro_role
def test_auditor_is_read_only(auditor_conn):
    auditor_conn.execute("SELECT count(*) FROM audit_logs")
    assert_denied(auditor_conn, "DELETE FROM audit_logs")
    assert_denied(auditor_conn, "INSERT INTO security_alerts (rule_id, severity, dedup_key) VALUES ('x','LOW','k')")
    assert_denied(auditor_conn, "SELECT * FROM vault_secrets")


# --------------------------------------------------------- general / schema
def test_roles_are_not_owners_and_cannot_bypass_rls(superuser_conn):
    rows = superuser_conn.execute(
        "SELECT rolname, rolcanlogin, rolsuper, rolbypassrls FROM pg_roles "
        "WHERE rolname IN ('vault_owner','vault_app_role','siem_worker_role','auditor_ro_role','vault_kms_role')").fetchall()
    info = {r[0]: r[1:] for r in rows}
    assert info["vault_owner"] == (False, False, False)
    for role in ("vault_app_role", "siem_worker_role", "auditor_ro_role", "vault_kms_role"):
        assert info[role] == (True, False, False)

    owners = superuser_conn.execute(
        "SELECT DISTINCT tableowner FROM pg_tables WHERE schemaname = 'public'").fetchall()
    assert owners == [("vault_owner",)]


def test_public_has_no_access(superuser_conn):
    assert superuser_conn.execute(
        "SELECT has_schema_privilege('public', 'public', 'USAGE')").fetchone()[0] is False
    assert superuser_conn.execute(
        "SELECT has_table_privilege('public', 'audit_logs', 'SELECT')").fetchone()[0] is False


def test_partitions_exist(superuser_conn):
    rows = superuser_conn.execute(
        "SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid "
        "WHERE i.inhparent = 'audit_logs'::regclass").fetchall()
    names = {r[0] for r in rows}
    assert "audit_logs_default" in names
    assert len(names) == 1 + 7  # default + 3 past + current + 3 future


def test_create_audit_partitions_is_idempotent(superuser_conn):
    superuser_conn.execute("SET ROLE vault_owner")
    assert superuser_conn.execute("SELECT create_audit_partitions(3)").fetchone()[0] == 0
    assert superuser_conn.execute("SELECT create_audit_partitions(3)").fetchone()[0] == 0
    superuser_conn.rollback()


def test_partition_owner_is_vault_owner_even_when_called_by_superuser(superuser_conn):
    # No SET ROLE: SECURITY DEFINER must make vault_owner the owner anyway.
    # months_ahead=4 creates one new partition; rollback removes it again.
    assert superuser_conn.execute("SELECT create_audit_partitions(4)").fetchone()[0] == 1
    owners = superuser_conn.execute(
        "SELECT DISTINCT pg_get_userbyid(c.relowner) FROM pg_inherits i "
        "JOIN pg_class c ON c.oid = i.inhrelid WHERE i.inhparent = 'audit_logs'::regclass").fetchall()
    assert owners == [("vault_owner",)]
    superuser_conn.rollback()


def test_vault_owner_can_call_digest(superuser_conn):
    superuser_conn.execute("SET ROLE vault_owner")
    row = superuser_conn.execute("SELECT extensions.digest('x', 'sha256')").fetchone()
    assert len(row[0]) == 32
    row = superuser_conn.execute("SELECT extensions.digest('x'::bytea, 'sha256')").fetchone()
    assert len(row[0]) == 32
    superuser_conn.rollback()


def test_app_role_cannot_call_digest(app_conn):
    assert_denied(app_conn, "SELECT extensions.digest('x', 'sha256')")


def test_indexes_exist(superuser_conn):
    rows = superuser_conn.execute(
        "SELECT indexname FROM pg_indexes WHERE tablename = 'audit_logs'").fetchall()
    assert {r[0] for r in rows} >= {
        "audit_logs_created_at_brin", "audit_logs_tenant_ip_time",
        "audit_logs_tenant_actor_action_time", "audit_logs_chain_seq",
        "audit_logs_authfail_ip_time",
    }
    partial = superuser_conn.execute(
        "SELECT indexdef FROM pg_indexes WHERE indexname = 'audit_logs_authfail_ip_time'").fetchone()[0]
    assert "AUTH_FAIL" in partial


def test_audit_insert_lands_in_current_partition(app_conn):
    t = uuid.uuid4()
    app_conn.execute("SELECT set_config('app.current_tenant_id', %s, true)", (str(t),))
    app_conn.execute(AUDIT_INSERT, (t,))
    tbl = app_conn.execute("SELECT tableoid::regclass::text FROM audit_logs WHERE chain_id = %s", (t,)).fetchone()[0]
    assert tbl.startswith("audit_logs_20")
