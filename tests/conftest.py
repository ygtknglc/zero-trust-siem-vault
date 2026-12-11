"""Shared fixtures: one connection per database role, plus a superuser connection.

Connection settings come from the environment (same names as .env.example),
with defaults that match it.
"""
import os
import sys
import uuid
from pathlib import Path

import psycopg
import pytest

BACKEND_DIR = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

HOST = os.getenv("POSTGRES_HOST", "localhost")
PORT = os.getenv("POSTGRES_PORT", "5432")
DBNAME = os.getenv("POSTGRES_DB", "vault")

ROLE_PASSWORDS = {
    "postgres": os.getenv("POSTGRES_PASSWORD", "postgres"),
    "vault_app_role": os.getenv("VAULT_APP_PASSWORD", "vault_app_dev_pw"),
    "siem_worker_role": os.getenv("SIEM_WORKER_PASSWORD", "siem_worker_dev_pw"),
    "auditor_ro_role": os.getenv("AUDITOR_RO_PASSWORD", "auditor_ro_dev_pw"),
    "vault_kms_role": os.getenv("VAULT_KMS_PASSWORD", "vault_kms_dev_pw"),
}
SUPERUSER = os.getenv("POSTGRES_USER", "postgres")
ROLE_PASSWORDS[SUPERUSER] = ROLE_PASSWORDS["postgres"]


def _connect(user: str) -> psycopg.Connection:
    return psycopg.connect(
        host=HOST, port=PORT, dbname=DBNAME, user=user,
        password=ROLE_PASSWORDS[user], autocommit=False,
    )


def _role_fixture(user: str):
    @pytest.fixture
    def _fixture():
        conn = _connect(user)
        try:
            yield conn
        finally:
            conn.rollback()  # tests never leave changes behind
            conn.close()
    return _fixture


superuser_conn = _role_fixture(SUPERUSER)
app_conn = _role_fixture("vault_app_role")
siem_conn = _role_fixture("siem_worker_role")
auditor_conn = _role_fixture("auditor_ro_role")
kms_conn = _role_fixture("vault_kms_role")


@pytest.fixture
def tenant_user():
    """A committed organization + user (visible to other connections); removed afterwards."""
    tenant_id, user_id = uuid.uuid4(), uuid.uuid4()
    with _connect(SUPERUSER) as su:
        su.execute("INSERT INTO organizations (tenant_id, name) VALUES (%s, %s)",
                   (tenant_id, f"org-{tenant_id}"))
        su.execute("INSERT INTO users (user_id, tenant_id, email, role) VALUES (%s, %s, %s, 'developer')",
                   (user_id, tenant_id, f"{user_id}@example.com"))
    yield {"tenant_id": tenant_id, "user_id": user_id}
    with _connect(SUPERUSER) as su:
        su.execute("DELETE FROM users WHERE user_id = %s", (user_id,))
        su.execute("DELETE FROM organizations WHERE tenant_id = %s", (tenant_id,))
