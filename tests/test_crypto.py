"""F3 envelope encryption, AAD tamper detection, KEK rotation, and Vault CRUD tests."""
import base64
import logging
import os
from pathlib import Path
import threading
import time
import uuid

from cryptography.exceptions import InvalidTag
import httpx
import pytest
import pytest_asyncio
from psycopg import errors

from app.cli.rotate_kek import main as rotate_kek_cli_main
from app.cli.rotate_kek import rotate_kek, rotate_kek_detailed
from app.core.crypto import (
    KeyConfigurationError,
    LocalKeyProvider,
    UnknownKeyVersionError,
    decrypt_secret,
    encode_data_aad,
    encode_wrap_aad,
    encrypt_secret,
    get_key_provider,
    init_key_provider,
    set_key_provider,
)
from app.core.db import close_pool, init_pool
from app.core.security import generate_api_key
from app.main import app
from conftest import SUPERUSER, _connect


def _b64_key(seed_byte: int) -> str:
    return base64.b64encode(bytes([seed_byte]) * 32).decode("ascii")


KEK_V1_B64 = _b64_key(0x11)
KEK_V2_B64 = _b64_key(0x22)
WRONG_KEK_B64 = _b64_key(0x99)


def _flip_one_bit(buf: bytes, index: int = 0) -> bytes:
    mutable = bytearray(buf)
    mutable[index] ^= 0x01
    return bytes(mutable)


@pytest.fixture
def vault_actors():
    """Create Tenant A (admin, developer, auditor) and Tenant B (admin) with API keys."""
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
            (a_tid, f"vault-a-{a_tid}", b_tid, f"vault-b-{b_tid}"),
        )
        for label, tid, role in specs:
            uid, kid = uuid.uuid4(), uuid.uuid4()
            gen = generate_api_key()
            su.execute(
                "INSERT INTO users (user_id, tenant_id, email, role) VALUES (%s, %s, %s, %s)",
                (uid, tid, f"{label}-{uid}@vault.test", role),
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
async def vault_client(monkeypatch):
    """Configure deterministic test KEKs, open the async pool, and yield an ASGI test client."""
    monkeypatch.setenv("VAULT_KEK_CURRENT_VERSION", "1")
    monkeypatch.setenv("VAULT_KEK_V1", KEK_V1_B64)
    monkeypatch.setenv("VAULT_KEK_V2", KEK_V2_B64)
    init_key_provider()
    await init_pool(min_size=1, max_size=4)
    transport = httpx.ASGITransport(app=app, client=("198.51.100.50", 54000))
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            yield client
    finally:
        await close_pool()
        set_key_provider(None)


# --------------------------------------------------- unit envelope encryption
def test_encrypt_decrypt_roundtrip_and_aad_encoding():
    provider = LocalKeyProvider.from_env(
        {"VAULT_KEK_CURRENT_VERSION": "1", "VAULT_KEK_V1": KEK_V1_B64}
    )
    tid, sid = uuid.uuid4(), uuid.uuid4()

    assert len(encode_data_aad(tid, sid)) == 32
    assert len(encode_wrap_aad(tid, sid, 1)) == 36
    assert encode_wrap_aad(tid, sid, 1) != encode_wrap_aad(tid, sid, 2)

    for sample in (b"", "merhaba-zero-trust-🔐".encode("utf-8"), os.urandom(65536)):
        enc = encrypt_secret(sample, tenant_id=tid, secret_id=sid, key_provider=provider)
        assert len(enc.iv_nonce) == 12
        assert len(enc.dek_nonce) == 12
        assert len(enc.auth_tag) == 16
        assert len(enc.wrapped_dek) == 48
        assert enc.key_version == 1
        assert decrypt_secret(enc, tenant_id=tid, secret_id=sid, key_provider=provider) == sample


def test_same_plaintext_twice_produces_distinct_nonces_and_ciphertexts():
    provider = LocalKeyProvider.from_env(
        {"VAULT_KEK_CURRENT_VERSION": "1", "VAULT_KEK_V1": KEK_V1_B64}
    )
    tid, sid = uuid.uuid4(), uuid.uuid4()
    msg = b"identical-secret-payload"

    first = encrypt_secret(msg, tenant_id=tid, secret_id=sid, key_provider=provider)
    second = encrypt_secret(msg, tenant_id=tid, secret_id=sid, key_provider=provider)

    assert first.iv_nonce != second.iv_nonce
    assert first.dek_nonce != second.dek_nonce
    assert first.ciphertext != second.ciphertext
    assert first.auth_tag != second.auth_tag
    assert first.wrapped_dek != second.wrapped_dek


def test_single_bit_flip_or_aad_mismatch_or_wrong_kek_raises_invalid_tag():
    provider = LocalKeyProvider.from_env(
        {"VAULT_KEK_CURRENT_VERSION": "1", "VAULT_KEK_V1": KEK_V1_B64}
    )
    wrong_provider = LocalKeyProvider.from_env(
        {"VAULT_KEK_CURRENT_VERSION": "1", "VAULT_KEK_V1": WRONG_KEK_B64}
    )
    tid, sid = uuid.uuid4(), uuid.uuid4()
    enc = encrypt_secret(b"top-secret-value", tenant_id=tid, secret_id=sid, key_provider=provider)

    tampered_variants = [
        enc._replace(ciphertext=_flip_one_bit(enc.ciphertext)),
        enc._replace(auth_tag=_flip_one_bit(enc.auth_tag)),
        enc._replace(iv_nonce=_flip_one_bit(enc.iv_nonce)),
        enc._replace(wrapped_dek=_flip_one_bit(enc.wrapped_dek)),
        enc._replace(dek_nonce=_flip_one_bit(enc.dek_nonce)),
    ]
    for tampered in tampered_variants:
        with pytest.raises(InvalidTag):
            decrypt_secret(tampered, tenant_id=tid, secret_id=sid, key_provider=provider)

    # Wrong AAD components (different tenant_id or secret_id) -> InvalidTag.
    with pytest.raises(InvalidTag):
        decrypt_secret(enc, tenant_id=uuid.uuid4(), secret_id=sid, key_provider=provider)
    with pytest.raises(InvalidTag):
        decrypt_secret(enc, tenant_id=tid, secret_id=uuid.uuid4(), key_provider=provider)

    # Wrong KEK -> InvalidTag when unwrapping the DEK.
    with pytest.raises(InvalidTag):
        decrypt_secret(enc, tenant_id=tid, secret_id=sid, key_provider=wrong_provider)


@pytest.mark.parametrize(
    "bad_env",
    [
        {},
        {"VAULT_KEK_CURRENT_VERSION": "1"},
        {"VAULT_KEK_V1": KEK_V1_B64},
        {"VAULT_KEK_CURRENT_VERSION": "2", "VAULT_KEK_V1": KEK_V1_B64},
        {
            "VAULT_KEK_CURRENT_VERSION": "1",
            "VAULT_KEK_V1": base64.b64encode(b"too-short-16byte").decode("ascii"),
        },
        {"VAULT_KEK_CURRENT_VERSION": "1", "VAULT_KEK_V1": "not-valid-base64!!!"},
        {"VAULT_KEK_CURRENT_VERSION": "abc", "VAULT_KEK_V1": KEK_V1_B64},
        {"VAULT_KEK_CURRENT_VERSION": "1", "VAULT_KEK_V0": KEK_V1_B64},
    ],
)
def test_local_key_provider_rejects_missing_or_malformed_keks(bad_env):
    with pytest.raises(KeyConfigurationError):
        LocalKeyProvider.from_env(bad_env)


# ------------------------------------ Rogue DBA swaps & zero-plaintext check
@pytest.mark.asyncio
async def test_rogue_dba_ciphertext_copy_intra_and_cross_tenant_detected_with_500(
    vault_client, vault_actors
):
    a_headers = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    b_headers = {"X-API-Key": vault_actors["b_admin"]["raw_key"]}

    rx = await vault_client.post(
        "/v1/secrets", json={"secret_name": "secret_x", "plaintext": "value-of-x"}, headers=a_headers
    )
    ry = await vault_client.post(
        "/v1/secrets", json={"secret_name": "secret_y", "plaintext": "value-of-y"}, headers=a_headers
    )
    rz = await vault_client.post(
        "/v1/secrets", json={"secret_name": "secret_z", "plaintext": "value-of-z"}, headers=b_headers
    )
    assert (rx.status_code, ry.status_code, rz.status_code) == (201, 201, 201)

    x_id = rx.json()["secret_id"]
    y_id = ry.json()["secret_id"]
    z_id = rz.json()["secret_id"]

    # 1. Intra-tenant attack: Rogue DBA copies X's encrypted payload columns onto Y.
    with _connect(SUPERUSER) as su:
        su.execute(
            """
            UPDATE vault_secrets AS dst
            SET ciphertext  = src.ciphertext,
                iv_nonce    = src.iv_nonce,
                auth_tag    = src.auth_tag,
                wrapped_dek = src.wrapped_dek,
                dek_nonce   = src.dek_nonce
            FROM vault_secrets AS src
            WHERE src.secret_id = %s
              AND dst.secret_id = %s
            """,
            (x_id, y_id),
        )

    tampered_intra = await vault_client.get(f"/v1/secrets/{y_id}", headers=a_headers)
    assert tampered_intra.status_code == 500
    assert tampered_intra.json() == {"detail": "Integrity check failed"}

    # 2. Cross-tenant attack: Rogue DBA copies Tenant A's X columns onto Tenant B's Z.
    with _connect(SUPERUSER) as su:
        su.execute(
            """
            UPDATE vault_secrets AS dst
            SET ciphertext  = src.ciphertext,
                iv_nonce    = src.iv_nonce,
                auth_tag    = src.auth_tag,
                wrapped_dek = src.wrapped_dek,
                dek_nonce   = src.dek_nonce,
                key_version = src.key_version
            FROM vault_secrets AS src
            WHERE src.secret_id = %s
              AND dst.secret_id = %s
            """,
            (x_id, z_id),
        )

    tampered_cross = await vault_client.get(f"/v1/secrets/{z_id}", headers=b_headers)
    assert tampered_cross.status_code == 500
    assert tampered_cross.json() == {"detail": "Integrity check failed"}


@pytest.mark.asyncio
async def test_no_plaintext_marker_stored_anywhere_in_vault_secrets(vault_client, vault_actors):
    marker = "PLAINTEXT_CANARY_DO_NOT_APPEAR_IN_DB_88776655"
    headers = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}

    resp = await vault_client.post(
        "/v1/secrets",
        json={"secret_name": "canary.secret", "plaintext": marker},
        headers=headers,
    )
    assert resp.status_code == 201
    sid = resp.json()["secret_id"]

    needle = b"PLAINTEXT_CANARY"
    with _connect(SUPERUSER) as su:
        row = su.execute(
            """
            SELECT ciphertext, iv_nonce, auth_tag, wrapped_dek, dek_nonce
            FROM vault_secrets
            WHERE secret_id = %s
            """,
            (sid,),
        ).fetchone()

    for col_bytes in row:
        assert needle not in bytes(col_bytes)


# -------------------------------------------------------------- KEK rotation
@pytest.mark.asyncio
async def test_kek_rotation_rewraps_only_dek_and_survives_v1_removal(
    vault_client, vault_actors, monkeypatch
):
    a_headers = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    b_headers = {"X-API-Key": vault_actors["b_admin"]["raw_key"]}

    created: list[tuple[str, dict[str, str], str]] = []
    for idx, (hdrs, plain) in enumerate(
        [
            (a_headers, "alpha-v1-secret-1"),
            (a_headers, "alpha-v1-secret-2"),
            (b_headers, "bravo-v1-secret-1"),
        ]
    ):
        resp = await vault_client.post(
            "/v1/secrets",
            json={"secret_name": f"rot_{idx}", "plaintext": plain},
            headers=hdrs,
        )
        assert resp.status_code == 201
        assert resp.json()["key_version"] == 1
        created.append((resp.json()["secret_id"], hdrs, plain))

    ids = [uuid.UUID(item[0]) for item in created]

    with _connect(SUPERUSER) as su:
        before = {
            row[0]: row[1:]
            for row in su.execute(
                """
                SELECT secret_id, ciphertext, iv_nonce, auth_tag, wrapped_dek, dek_nonce, key_version
                FROM vault_secrets
                WHERE secret_id = ANY(%s)
                """,
                (ids,),
            ).fetchall()
        }

    # Run CLI entry point with batch_size=2 so multi-batch transaction handling is exercised.
    exit_code = rotate_kek_cli_main(["--from", "1", "--to", "2", "--batch-size", "2"])
    assert exit_code == 0

    # Running a second time is a clean no-op (0 remaining v1 rows).
    assert rotate_kek(from_version=1, to_version=2, batch_size=2) == 0

    with _connect(SUPERUSER) as su:
        after = {
            row[0]: row[1:]
            for row in su.execute(
                """
                SELECT secret_id, ciphertext, iv_nonce, auth_tag, wrapped_dek, dek_nonce, key_version
                FROM vault_secrets
                WHERE secret_id = ANY(%s)
                """,
                (ids,),
            ).fetchall()
        }

    for sid in ids:
        ct_b, iv_b, tag_b, wdek_b, dnonce_b, ver_b = before[sid]
        ct_a, iv_a, tag_a, wdek_a, dnonce_a, ver_a = after[sid]
        assert ver_b == 1 and ver_a == 2
        # Ciphertext, data nonce, and data auth_tag MUST NOT change during KEK rotation.
        assert bytes(ct_a) == bytes(ct_b)
        assert bytes(iv_a) == bytes(iv_b)
        assert bytes(tag_a) == bytes(tag_b)
        # Only the wrapped DEK and its wrap nonce were re-encrypted.
        assert bytes(wdek_a) != bytes(wdek_b)
        assert bytes(dnonce_a) != bytes(dnonce_b)

    # Retire VAULT_KEK_V1 completely from the environment and promote v2 to current.
    monkeypatch.delenv("VAULT_KEK_V1", raising=False)
    monkeypatch.setenv("VAULT_KEK_CURRENT_VERSION", "2")
    init_key_provider()
    with pytest.raises(UnknownKeyVersionError):
        get_key_provider().get_kek(1)

    for sid_str, hdrs, expected_plain in created:
        read_resp = await vault_client.get(f"/v1/secrets/{sid_str}", headers=hdrs)
        assert read_resp.status_code == 200
        body = read_resp.json()
        assert body["plaintext"] == expected_plain
        assert body["key_version"] == 2


# ------------------------------------------ CRUD, RBAC, isolation, Pydantic
@pytest.mark.asyncio
async def test_vault_crud_lifecycle_and_put_reencrypts_with_fresh_dek_and_nonce(
    vault_client, vault_actors
):
    admin_hdrs = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    dev_hdrs = {"X-API-Key": vault_actors["a_dev"]["raw_key"]}

    create_resp = await vault_client.post(
        "/v1/secrets",
        json={"secret_name": "db.password", "plaintext": "initial-pass"},
        headers=dev_hdrs,
    )
    assert create_resp.status_code == 201
    sid = create_resp.json()["secret_id"]
    assert "plaintext" not in create_resp.json()

    # Duplicate name within the same tenant -> 409.
    dup_resp = await vault_client.post(
        "/v1/secrets",
        json={"secret_name": "db.password", "plaintext": "other"},
        headers=dev_hdrs,
    )
    assert dup_resp.status_code == 409

    with _connect(SUPERUSER) as su:
        first_crypto = su.execute(
            "SELECT ciphertext, iv_nonce, auth_tag, wrapped_dek, dek_nonce "
            "FROM vault_secrets WHERE secret_id = %s",
            (sid,),
        ).fetchone()

    # PUT even with identical plaintext MUST generate a fresh DEK and fresh nonces.
    put_resp = await vault_client.put(
        f"/v1/secrets/{sid}",
        json={"plaintext": "updated-pass"},
        headers=dev_hdrs,
    )
    assert put_resp.status_code == 200

    with _connect(SUPERUSER) as su:
        second_crypto = su.execute(
            "SELECT ciphertext, iv_nonce, auth_tag, wrapped_dek, dek_nonce "
            "FROM vault_secrets WHERE secret_id = %s",
            (sid,),
        ).fetchone()

    for old_col, new_col in zip(first_crypto, second_crypto, strict=True):
        assert bytes(old_col) != bytes(new_col)

    get_resp = await vault_client.get(f"/v1/secrets/{sid}", headers=dev_hdrs)
    assert get_resp.status_code == 200
    assert get_resp.json()["plaintext"] == "updated-pass"

    # Developer cannot DELETE -> 403; tenant_admin CAN DELETE -> 204.
    dev_del = await vault_client.delete(f"/v1/secrets/{sid}", headers=dev_hdrs)
    assert dev_del.status_code == 403

    admin_del = await vault_client.delete(f"/v1/secrets/{sid}", headers=admin_hdrs)
    assert admin_del.status_code == 204

    after_del = await vault_client.get(f"/v1/secrets/{sid}", headers=admin_hdrs)
    assert after_del.status_code == 404


@pytest.mark.asyncio
async def test_auditor_forbidden_from_all_secret_endpoints_and_cross_tenant_returns_404(
    vault_client, vault_actors
):
    a_admin = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    a_auditor = {"X-API-Key": vault_actors["a_auditor"]["raw_key"]}
    b_admin = {"X-API-Key": vault_actors["b_admin"]["raw_key"]}

    created = await vault_client.post(
        "/v1/secrets",
        json={"secret_name": "stripe.live.key", "plaintext": "sk_live_demo"},
        headers=a_admin,
    )
    assert created.status_code == 201
    a_sid = created.json()["secret_id"]

    # Auditor receives 403 on every /v1/secrets operation.
    assert (
        await vault_client.post(
            "/v1/secrets", json={"secret_name": "aud", "plaintext": "x"}, headers=a_auditor
        )
    ).status_code == 403
    assert (await vault_client.get("/v1/secrets", headers=a_auditor)).status_code == 403
    assert (await vault_client.get(f"/v1/secrets/{a_sid}", headers=a_auditor)).status_code == 403
    assert (
        await vault_client.put(f"/v1/secrets/{a_sid}", json={"plaintext": "y"}, headers=a_auditor)
    ).status_code == 403
    assert (await vault_client.delete(f"/v1/secrets/{a_sid}", headers=a_auditor)).status_code == 403

    # Tenant B probing Tenant A's secret gets the exact same 404 as a nonexistent UUID.
    missing_id = str(uuid.uuid4())
    cross_get = await vault_client.get(f"/v1/secrets/{a_sid}", headers=b_admin)
    missing_get = await vault_client.get(f"/v1/secrets/{missing_id}", headers=b_admin)
    cross_put = await vault_client.put(
        f"/v1/secrets/{a_sid}", json={"plaintext": "tamper"}, headers=b_admin
    )
    cross_del = await vault_client.delete(f"/v1/secrets/{a_sid}", headers=b_admin)

    for resp in (cross_get, missing_get, cross_put, cross_del):
        assert resp.status_code == 404
        assert resp.json() == missing_get.json()

    # Tenant B listing secrets sees 0 items.
    b_list = await vault_client.get("/v1/secrets?limit=10&offset=0", headers=b_admin)
    assert b_list.status_code == 200
    assert b_list.json() == []


@pytest.mark.asyncio
async def test_pydantic_validation_and_pagination_limits(vault_client, vault_actors):
    hdrs = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}

    # Invalid secret_name characters, empty name, >128 chars, extra fields, >64 KB value.
    invalid_payloads = [
        {"secret_name": "bad name with spaces", "plaintext": "v"},
        {"secret_name": "../traversal", "plaintext": "v"},
        {"secret_name": "", "plaintext": "v"},
        {"secret_name": "a" * 129, "plaintext": "v"},
        {"secret_name": "valid.name", "plaintext": "v", "unexpected": True},
        {"secret_name": "oversized", "plaintext": "x" * (64 * 1024 + 1)},
    ]
    for bad in invalid_payloads:
        resp = await vault_client.post("/v1/secrets", json=bad, headers=hdrs)
        assert resp.status_code == 422, f"Expected 422 for payload keys={list(bad.keys())}"

    # Pagination bounds: limit > 100, limit < 1, offset < 0 -> 422.
    assert (await vault_client.get("/v1/secrets?limit=101", headers=hdrs)).status_code == 422
    assert (await vault_client.get("/v1/secrets?limit=0", headers=hdrs)).status_code == 422
    assert (await vault_client.get("/v1/secrets?offset=-1", headers=hdrs)).status_code == 422

    # Valid pagination slice.
    for i in range(3):
        r = await vault_client.post(
            "/v1/secrets",
            json={"secret_name": f"page_{i}", "plaintext": f"val-{i}"},
            headers=hdrs,
        )
        assert r.status_code == 201

    page = await vault_client.get("/v1/secrets?limit=2&offset=1", headers=hdrs)
    assert page.status_code == 200
    assert [item["secret_name"] for item in page.json()] == ["page_1", "page_2"]
    assert all("plaintext" not in item for item in page.json())


@pytest.mark.asyncio
async def test_listing_is_not_a_secret_read(vault_client, vault_actors):
    """Listing returns metadata only: no plaintext, and nothing that EXFIL_BURST counts."""
    hdrs = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    for i in range(3):
        r = await vault_client.post(
            "/v1/secrets", json={"secret_name": f"meta_{i}", "plaintext": f"v-{i}"}, headers=hdrs
        )
        assert r.status_code == 201

    listed = await vault_client.get("/v1/secrets", headers=hdrs)
    assert listed.status_code == 200
    assert len(listed.json()) == 3
    assert all("plaintext" not in item for item in listed.json())

    with _connect(SUPERUSER) as su:
        reads = su.execute(
            "SELECT count(*) FROM audit_logs WHERE tenant_id = %s AND action_type = 'READ'",
            (vault_actors["a_admin"]["tenant_id"],),
        ).fetchone()[0]
    assert reads == 0


# -------------------------------------------- vault_kms_role least privilege
@pytest.mark.asyncio
async def test_vault_kms_role_cannot_read_or_modify_ciphertext_or_delete(
    vault_client, vault_actors, kms_conn
):
    hdrs = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    created = await vault_client.post(
        "/v1/secrets",
        json={"secret_name": "kms.boundary", "plaintext": "never-readable-by-kms"},
        headers=hdrs,
    )
    assert created.status_code == 201
    sid = created.json()["secret_id"]

    # Allowed: reading DEK-wrapping metadata across tenants.
    row = kms_conn.execute(
        "SELECT secret_id, key_version FROM vault_secrets WHERE secret_id = %s",
        (sid,),
    ).fetchone()
    assert row == (uuid.UUID(sid), 1)

    forbidden_queries = [
        ("SELECT ciphertext FROM vault_secrets WHERE secret_id = %s", (sid,)),
        ("SELECT iv_nonce FROM vault_secrets WHERE secret_id = %s", (sid,)),
        ("SELECT auth_tag FROM vault_secrets WHERE secret_id = %s", (sid,)),
        ("SELECT secret_name FROM vault_secrets WHERE secret_id = %s", (sid,)),
        ("UPDATE vault_secrets SET secret_name = 'pwn' WHERE secret_id = %s", (sid,)),
        ("UPDATE vault_secrets SET ciphertext = '\\x00' WHERE secret_id = %s", (sid,)),
        ("UPDATE vault_secrets SET iv_nonce = '\\x00' WHERE secret_id = %s", (sid,)),
        ("UPDATE vault_secrets SET auth_tag = '\\x00' WHERE secret_id = %s", (sid,)),
        ("DELETE FROM vault_secrets WHERE secret_id = %s", (sid,)),
        ("SELECT * FROM users", None),
        ("SELECT * FROM audit_logs", None),
    ]
    for sql, params in forbidden_queries:
        with pytest.raises(errors.InsufficientPrivilege):
            kms_conn.execute(sql, params)
        kms_conn.rollback()


# -------------------------------------------- F3 follow-up resilience tests
@pytest.mark.asyncio
async def test_rotate_kek_skips_and_reports_invalid_tag_rows_with_nonzero_exit(
    vault_client, vault_actors, capsys
):
    hdrs = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    ids: list[str] = []
    for idx in range(3):
        resp = await vault_client.post(
            "/v1/secrets",
            json={"secret_name": f"corrupt_batch_{idx}", "plaintext": f"plain-{idx}"},
            headers=hdrs,
        )
        assert resp.status_code == 201
        ids.append(resp.json()["secret_id"])

    corrupt_id = ids[1]
    with _connect(SUPERUSER) as su:
        row = su.execute(
            "SELECT wrapped_dek FROM vault_secrets WHERE secret_id = %s",
            (corrupt_id,),
        ).fetchone()
        su.execute(
            "UPDATE vault_secrets SET wrapped_dek = %s WHERE secret_id = %s",
            (_flip_one_bit(bytes(row[0])), corrupt_id),
        )

    exit_code = rotate_kek_cli_main(
        ["--from", "1", "--to", "2", "--batch-size", "1", "--max-retries", "1", "--retry-delay", "0.01"]
    )
    captured = capsys.readouterr()

    assert exit_code != 0
    assert corrupt_id in captured.err
    assert "DO NOT remove old KEK" in captured.err

    # Healthy rows rotated to v2; corrupted row remained at v1 without infinite loop.
    with _connect(SUPERUSER) as su:
        versions = dict(
            su.execute(
                "SELECT secret_id::text, key_version FROM vault_secrets WHERE secret_id = ANY(%s)",
                ([uuid.UUID(x) for x in ids],),
            ).fetchall()
        )
    assert versions[ids[0]] == 2
    assert versions[corrupt_id] == 1
    assert versions[ids[2]] == 2


@pytest.mark.asyncio
async def test_rotate_kek_retries_locked_rows_and_fails_safely_if_lock_persists(
    vault_client, vault_actors, capsys
):
    hdrs = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    r1 = await vault_client.post(
        "/v1/secrets", json={"secret_name": "lock_transient", "plaintext": "p1"}, headers=hdrs
    )
    r2 = await vault_client.post(
        "/v1/secrets", json={"secret_name": "lock_persistent", "plaintext": "p2"}, headers=hdrs
    )
    s1, s2 = r1.json()["secret_id"], r2.json()["secret_id"]

    # 1. Persistent lock: SKIP LOCKED skips s2, retries exhaust, CLI returns non-zero & warns.
    lock_conn = _connect(SUPERUSER)
    try:
        lock_conn.execute(
            "SELECT 1 FROM vault_secrets WHERE secret_id = %s FOR UPDATE",
            (s2,),
        )
        exit_code = rotate_kek_cli_main(
            ["--from", "1", "--to", "2", "--max-retries", "1", "--retry-delay", "0.03"]
        )
        captured = capsys.readouterr()
        assert exit_code == 1
        assert "DO NOT remove old KEK" in captured.err
    finally:
        lock_conn.rollback()
        lock_conn.close()

    # 2. Transient lock on s2 released shortly after start: retry succeeds and finishes cleanly.
    transient_conn = _connect(SUPERUSER)
    transient_conn.execute(
        "SELECT 1 FROM vault_secrets WHERE secret_id = %s FOR UPDATE",
        (s2,),
    )

    def _release_soon() -> None:
        time.sleep(0.06)
        transient_conn.rollback()
        transient_conn.close()

    releaser = threading.Thread(target=_release_soon, daemon=True)
    releaser.start()
    result = rotate_kek_detailed(
        from_version=1,
        to_version=2,
        max_lock_retries=5,
        retry_delay_seconds=0.04,
    )
    releaser.join(timeout=2.0)

    assert result.ok is True
    assert result.remaining_unrotated == 0
    assert (await vault_client.get(f"/v1/secrets/{s1}", headers=hdrs)).status_code == 200
    assert (await vault_client.get(f"/v1/secrets/{s2}", headers=hdrs)).status_code == 200


@pytest.mark.asyncio
async def test_unknown_key_version_on_decrypt_returns_opaque_500_and_logs_distinct_cause(
    vault_client, vault_actors, monkeypatch, caplog
):
    hdrs = {"X-API-Key": vault_actors["a_admin"]["raw_key"]}
    created = await vault_client.post(
        "/v1/secrets",
        json={"secret_name": "unrotated.v1", "plaintext": "stranded"},
        headers=hdrs,
    )
    assert created.status_code == 201
    sid = created.json()["secret_id"]

    # Prematurely drop v1 without rotating the row.
    monkeypatch.delenv("VAULT_KEK_V1", raising=False)
    monkeypatch.setenv("VAULT_KEK_CURRENT_VERSION", "2")
    init_key_provider()

    with caplog.at_level(logging.ERROR):
        resp = await vault_client.get(f"/v1/secrets/{sid}", headers=hdrs)

    assert resp.status_code == 500
    assert resp.json() == {"detail": "Integrity check failed"}
    assert any("Missing KEK version 1" in rec.getMessage() for rec in caplog.records)


def test_docker_compose_api_uses_env_file():
    compose_text = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text(
        encoding="utf-8"
    )
    assert "env_file:" in compose_text
    assert "- .env" in compose_text
    assert "VAULT_KEK_V1:" not in compose_text
