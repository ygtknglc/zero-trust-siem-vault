"""F6 SIEM detection rules, active response, signing, and LISTEN worker tests."""
from datetime import datetime, timezone
import random
import threading
import time
import uuid

import httpx
import pytest
import pytest_asyncio

from app.core.db import close_pool, init_pool
from app.core.security import generate_api_key
from app.main import app
from app.siem.chain_hash import (
    SYSTEM_CHAIN_ID,
    init_row_signing_key,
    load_siem_row_signing_key,
    set_row_signing_key,
    sign_audit_row_fields,
)
from app.siem.queries import RULE_RUNNERS
from app.siem.rules import run_rules_cycle
from app.siem.verifier import verify_all_chains
from app.siem.worker import run_loop
from conftest import SUPERUSER, _connect

LOCAL_ALLOWLIST = "127.0.0.1/32,::1/128"


@pytest.fixture(autouse=True)
def _row_key_and_cleanup():
    """API row-signing key for helpers; wipe everything the test created afterwards."""
    init_row_signing_key()
    created = {"tenants": [], "ips": []}
    started = datetime.now(timezone.utc)
    yield created
    set_row_signing_key(None)
    with _connect(SUPERUSER) as su:
        for tid in created["tenants"]:
            su.execute("DELETE FROM security_alerts WHERE tenant_id = %s", (tid,))
            su.execute("DELETE FROM audit_logs WHERE chain_id = %s", (tid,))
            su.execute("DELETE FROM chain_head WHERE chain_id = %s", (tid,))
            su.execute("DELETE FROM chain_anchors WHERE chain_id = %s", (tid,))
            su.execute("DELETE FROM api_keys WHERE tenant_id = %s", (tid,))
            su.execute("DELETE FROM users WHERE tenant_id = %s", (tid,))
            su.execute("DELETE FROM organizations WHERE tenant_id = %s", (tid,))
        su.execute("DELETE FROM blocked_ips WHERE reason LIKE 'SIEM:%%'")
        su.execute("DELETE FROM security_alerts WHERE created_at >= %s", (started,))
        su.execute("DELETE FROM chain_anchors WHERE chain_id = %s", (SYSTEM_CHAIN_ID,))
        su.execute("DELETE FROM audit_logs WHERE chain_id = %s", (SYSTEM_CHAIN_ID,))
        su.execute("DELETE FROM chain_head WHERE chain_id = %s", (SYSTEM_CHAIN_ID,))
        su.execute("DELETE FROM siem_state")


@pytest.fixture
def make_tenant(_row_key_and_cleanup):
    def _make(threshold: int = 50) -> dict:
        tid, uid, kid = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
        key = generate_api_key()
        with _connect(SUPERUSER) as su:
            su.execute(
                "INSERT INTO organizations (tenant_id, name, exfil_threshold_per_min) VALUES (%s, %s, %s)",
                (tid, f"siem-{tid}", threshold),
            )
            su.execute(
                "INSERT INTO users (user_id, tenant_id, email, role) VALUES (%s, %s, %s, 'developer')",
                (uid, tid, f"{uid}@siem.test"),
            )
            su.execute(
                "INSERT INTO api_keys (key_id, tenant_id, user_id, key_prefix, key_hash) "
                "VALUES (%s, %s, %s, %s, %s)",
                (kid, tid, uid, key.key_prefix, key.key_hash),
            )
        _row_key_and_cleanup["tenants"].append(tid)
        return {
            "tenant_id": tid,
            "user_id": uid,
            "key_id": kid,
            "raw_key": key.raw_key,
            "prefix": key.key_prefix,
        }

    return _make


def _unique_ip() -> str:
    return f"198.18.{random.randint(0, 255)}.{random.randint(1, 254)}"


def _max_log_id() -> int:
    with _connect(SUPERUSER) as su:
        return int(su.execute("SELECT coalesce(max(log_id), 0) FROM audit_logs").fetchone()[0])


def _insert_signed(tenant: dict, action: str, n: int, target_fn=lambda i: f"secret-{i}") -> None:
    ip, ua = "10.77.0.1", "siem-test"
    with _connect("vault_app_role") as conn:
        for i in range(n):
            event_id, req_id = uuid.uuid4(), uuid.uuid4()
            target = target_fn(i)
            sig = sign_audit_row_fields(
                signer="api", event_id=event_id, tenant_id=tenant["tenant_id"],
                actor_id=tenant["user_id"], api_key_id=tenant["key_id"], action_type=action,
                target_resource=target, ip_address=ip, user_agent=ua, request_id=req_id,
            )
            with conn.transaction():
                conn.execute(
                    "SELECT set_config('app.current_tenant_id', %s, true)", (str(tenant["tenant_id"]),)
                )
                conn.execute(
                    """
                    INSERT INTO audit_logs (
                        tenant_id, actor_id, api_key_id, action_type, target_resource,
                        ip_address, user_agent, request_id, event_id, signer, app_sig
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'api', %s)
                    """,
                    (tenant["tenant_id"], tenant["user_id"], tenant["key_id"], action,
                     target, ip, ua, req_id, event_id, sig),
                )


def _auth_fail(ip: str, prefixes: list[str]) -> None:
    with _connect("vault_app_role") as conn:
        for prefix in prefixes:
            event_id, req_id = uuid.uuid4(), uuid.uuid4()
            sig = sign_audit_row_fields(
                signer="api", event_id=event_id, tenant_id=None, actor_id=None, api_key_id=None,
                action_type="AUTH_FAIL", target_resource=f"key_prefix:{prefix}",
                ip_address=ip, user_agent="siem-test", request_id=req_id,
            )
            with conn.transaction():
                conn.execute(
                    "SELECT log_auth_failure(%s, %s, %s, %s, %s, %s)",
                    (ip, "siem-test", prefix, req_id, sig, event_id),
                )


def _prefixes(n: int, offset: int = 0) -> list[str]:
    return [f"{offset + i:08x}" for i in range(n)]


def _run(since: int, rules: list[str], **kwargs):
    kwargs.setdefault("allowlist", LOCAL_ALLOWLIST)
    kwargs.setdefault("dry_run", False)
    result = run_rules_cycle(
        since_log_id=since,
        rule_ids=rules,
        signing_key=load_siem_row_signing_key(),
        **kwargs,
    )
    assert result.errors == {}
    return result


def _alerts(rule_id: str, like: str):
    with _connect(SUPERUSER) as su:
        return su.execute(
            "SELECT severity, action_taken, evidence FROM security_alerts "
            "WHERE rule_id = %s AND dedup_key LIKE %s",
            (rule_id, like),
        ).fetchall()


def _key_revoked(key_id: uuid.UUID) -> bool:
    with _connect(SUPERUSER) as su:
        return su.execute("SELECT is_revoked FROM api_keys WHERE key_id = %s", (key_id,)).fetchone()[0]


def _ip_blocked(ip: str) -> bool:
    with _connect(SUPERUSER) as su:
        row = su.execute(
            "SELECT blocked_until > now() FROM blocked_ips WHERE ip_address = %s", (ip,)
        ).fetchone()
    return bool(row and row[0])


@pytest_asyncio.fixture
async def api_pool():
    await init_pool(min_size=1, max_size=4)
    yield
    await close_pool()


def _client(ip: str) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(ip, 50000))
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


# ----------------------------------------------------------------- EXFIL_BURST
def test_exfil_burst_threshold_revocation_dedup_and_signed_admin_row(make_tenant, tmp_path):
    t = make_tenant(threshold=5)
    since = _max_log_id()
    like = f"EXFIL_BURST|{t['tenant_id']}:%"

    _insert_signed(t, "READ", 5)  # exactly at threshold -> not "greater than"
    _run(since, ["EXFIL_BURST"])
    assert _alerts("EXFIL_BURST", like) == []
    assert _key_revoked(t["key_id"]) is False

    _insert_signed(t, "READ", 2)  # 7 > 5
    first = _run(since, ["EXFIL_BURST"])
    alerts = _alerts("EXFIL_BURST", like)
    assert len(alerts) == 1
    assert alerts[0][0] == "CRITICAL" and alerts[0][1] == "API_KEY_REVOKED"
    assert _key_revoked(t["key_id"]) is True
    assert len(first.created) == 1

    second = _run(since, ["EXFIL_BURST"])  # dedup: no new alert, no repeated action
    assert second.created == []
    assert len(_alerts("EXFIL_BURST", like)) == 1

    # SIEM's own ADMIN record is on the tenant chain and passes the verifier (signer = siem).
    with _connect(SUPERUSER) as su:
        admin = su.execute(
            "SELECT signer, target_resource FROM audit_logs "
            "WHERE chain_id = %s AND action_type = 'ADMIN'",
            (t["tenant_id"],),
        ).fetchall()
    assert len(admin) == 1 and admin[0][0] == "siem"
    assert admin[0][1].startswith("API_KEY_REVOKED:")
    report = verify_all_chains(
        full=True, anchor_file=tmp_path / "none.jsonl", emit_alerts=False
    )
    assert [v for v in report.violations if v.chain_id == t["tenant_id"]] == []


@pytest.mark.asyncio
async def test_revoked_key_after_exfil_gets_401(make_tenant, api_pool):
    t = make_tenant(threshold=5)
    since = _max_log_id()
    _insert_signed(t, "READ", 8)
    async with _client("198.51.100.201") as client:
        before = await client.get("/v1/whoami", headers={"X-API-Key": t["raw_key"]})
        assert before.status_code == 200
        _run(since, ["EXFIL_BURST"])
        after = await client.get("/v1/whoami", headers={"X-API-Key": t["raw_key"]})
        assert after.status_code == 401


def test_tenant_specific_exfil_threshold_is_applied(make_tenant):
    strict = make_tenant(threshold=5)
    lenient = make_tenant(threshold=50)
    since = _max_log_id()
    _insert_signed(strict, "READ", 10)
    _insert_signed(lenient, "READ", 10)
    _run(since, ["EXFIL_BURST"])
    assert len(_alerts("EXFIL_BURST", f"EXFIL_BURST|{strict['tenant_id']}:%")) == 1
    assert _alerts("EXFIL_BURST", f"EXFIL_BURST|{lenient['tenant_id']}:%") == []
    assert _key_revoked(strict["key_id"]) is True
    assert _key_revoked(lenient["key_id"]) is False


def test_exfil_dry_run_raises_alert_without_revoking(make_tenant):
    t = make_tenant(threshold=5)
    since = _max_log_id()
    _insert_signed(t, "READ", 8)
    _run(since, ["EXFIL_BURST"], dry_run=True)
    alerts = _alerts("EXFIL_BURST", f"EXFIL_BURST|{t['tenant_id']}:%")
    assert len(alerts) == 1 and alerts[0][1] == "DRY_RUN"
    assert _key_revoked(t["key_id"]) is False


# ------------------------------------------------------------- BRUTE_FORCE_IP
def test_brute_force_ip_threshold_block_dedup_and_dry_run():
    ip = _unique_ip()
    since = _max_log_id()
    like = f"BRUTE_FORCE_IP|{ip}|%"

    _auth_fail(ip, _prefixes(9, 100))
    _run(since, ["BRUTE_FORCE_IP"])
    assert _alerts("BRUTE_FORCE_IP", like) == [] and not _ip_blocked(ip)

    _auth_fail(ip, _prefixes(1, 200))  # 10th failure reaches the threshold
    _run(since, ["BRUTE_FORCE_IP"], dry_run=True)
    dry = _alerts("BRUTE_FORCE_IP", like)
    assert len(dry) == 1 and dry[0][0] == "HIGH" and dry[0][1] == "DRY_RUN"
    assert not _ip_blocked(ip)  # DRY_RUN applies no action

    with _connect(SUPERUSER) as su:  # same event again in live mode: use a fresh IP
        su.execute("DELETE FROM security_alerts WHERE dedup_key LIKE %s", (like,))
    _run(since, ["BRUTE_FORCE_IP"])
    live = _alerts("BRUTE_FORCE_IP", like)
    assert len(live) == 1 and live[0][1] == "IP_BLOCKED"
    assert _ip_blocked(ip)

    assert _run(since, ["BRUTE_FORCE_IP"]).created == []  # dedup
    with _connect(SUPERUSER) as su:
        admin = su.execute(
            "SELECT signer FROM audit_logs WHERE chain_id = %s AND action_type = 'ADMIN' "
            "AND target_resource LIKE %s",
            (SYSTEM_CHAIN_ID, f"IP_BLOCKED:ip:{ip}"),
        ).fetchall()
    assert admin == [("siem",)]


@pytest.mark.asyncio
async def test_blocked_ip_gets_403_and_allowlisted_ip_is_never_blocked(make_tenant, api_pool):
    t = make_tenant()
    blocked_ip, allowed_ip = _unique_ip(), _unique_ip()
    since = _max_log_id()
    _auth_fail(blocked_ip, _prefixes(10, 300))
    _auth_fail(allowed_ip, _prefixes(10, 400))
    _run(since, ["BRUTE_FORCE_IP"], allowlist=f"{LOCAL_ALLOWLIST},{allowed_ip}/32")

    assert _ip_blocked(blocked_ip) and not _ip_blocked(allowed_ip)
    allowed_alert = _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{allowed_ip}|%")
    assert len(allowed_alert) == 1 and allowed_alert[0][1] == "ALLOWLISTED"  # alert still raised

    async with _client(blocked_ip) as client:
        resp = await client.get("/v1/whoami", headers={"X-API-Key": t["raw_key"]})
        assert resp.status_code == 403
    async with _client(allowed_ip) as client:
        resp = await client.get("/v1/whoami", headers={"X-API-Key": t["raw_key"]})
        assert resp.status_code == 200


# -------------------------------------------------------------- CRED_STUFFING
def test_cred_stuffing_needs_distinct_prefixes_not_repeated_attempts():
    same_prefix_ip, spray_ip = _unique_ip(), _unique_ip()
    since = _max_log_id()
    _auth_fail(same_prefix_ip, ["deadbeef"] * 8)  # many attempts, ONE prefix
    _auth_fail(spray_ip, _prefixes(4, 500))
    _run(since, ["CRED_STUFFING"])
    assert _alerts("CRED_STUFFING", f"CRED_STUFFING|{same_prefix_ip}|%") == []
    assert _alerts("CRED_STUFFING", f"CRED_STUFFING|{spray_ip}|%") == []  # 4 < 5

    _auth_fail(spray_ip, _prefixes(1, 600))  # 5th distinct prefix
    _run(since, ["CRED_STUFFING"])
    alerts = _alerts("CRED_STUFFING", f"CRED_STUFFING|{spray_ip}|%")
    assert len(alerts) == 1 and alerts[0][0] == "HIGH" and alerts[0][1] == "IP_BLOCKED"
    assert _ip_blocked(spray_ip) and not _ip_blocked(same_prefix_ip)
    assert _run(since, ["CRED_STUFFING"]).created == []


# ----------------------------------------------------------- BRUTE_FORCE_KEY
def test_brute_force_key_alerts_but_never_revokes_the_targeted_key(make_tenant):
    t = make_tenant()
    since = _max_log_id()
    for i in range(9):  # distinct source IPs: the per-IP rule must not be involved
        _auth_fail(f"198.18.{200 + i}.9", [t["prefix"]])
    _run(since, ["BRUTE_FORCE_KEY"])
    like = f"BRUTE_FORCE_KEY|key_prefix:{t['prefix']}|%"
    assert _alerts("BRUTE_FORCE_KEY", like) == []

    _auth_fail("198.18.210.9", [t["prefix"]])
    _run(since, ["BRUTE_FORCE_KEY"])
    alerts = _alerts("BRUTE_FORCE_KEY", like)
    assert len(alerts) == 1 and alerts[0][0] == "HIGH" and alerts[0][1] == "NONE"
    assert _key_revoked(t["key_id"]) is False  # attacker must not be able to lock out the owner
    assert _run(since, ["BRUTE_FORCE_KEY"]).created == []


# --------------------------------------------------------- CROSS_TENANT_PROBE
def test_cross_tenant_probe_threshold_and_key_revocation(make_tenant):
    t = make_tenant()
    since = _max_log_id()
    _insert_signed(t, "POLICY_VIOLATION", 4, lambda i: str(uuid.uuid4()))
    _run(since, ["CROSS_TENANT_PROBE"])
    like = f"CROSS_TENANT_PROBE|{t['tenant_id']}:%"
    assert _alerts("CROSS_TENANT_PROBE", like) == [] and not _key_revoked(t["key_id"])

    _insert_signed(t, "POLICY_VIOLATION", 1, lambda i: str(uuid.uuid4()))
    _run(since, ["CROSS_TENANT_PROBE"])
    alerts = _alerts("CROSS_TENANT_PROBE", like)
    assert len(alerts) == 1 and alerts[0][0] == "HIGH" and alerts[0][1] == "API_KEY_REVOKED"
    assert _key_revoked(t["key_id"]) is True
    assert _run(since, ["CROSS_TENANT_PROBE"]).created == []


# -------------------------------------------------------- INTEGRITY_FAILURE
def test_integrity_failure_admin_row_raises_critical_alert(make_tenant):
    t = make_tenant()
    since = _max_log_id()
    secret_id = uuid.uuid4()
    _insert_signed(t, "ADMIN", 1, lambda i: f"integrity:{secret_id}")
    _run(since, ["INTEGRITY_FAILURE"])
    alerts = _alerts("INTEGRITY_FAILURE", f"INTEGRITY_FAILURE|{t['tenant_id']}:%")
    assert len(alerts) == 1 and alerts[0][0] == "CRITICAL" and alerts[0][1] == "NONE"
    assert alerts[0][2]["target_resource"] == f"integrity:{secret_id}"
    assert _run(since, ["INTEGRITY_FAILURE"]).created == []


# ---------------------------------------------------- DEFAULT_PARTITION_HIT
def test_default_partition_row_raises_low_alert(make_tenant):
    t = make_tenant()
    since = _max_log_id()
    with _connect(SUPERUSER) as su:  # year 2000 has no monthly partition -> default partition
        su.execute(
            "INSERT INTO audit_logs (tenant_id, action_type, ip_address, created_at) "
            "VALUES (%s, 'READ', '10.0.0.1', '2000-01-01T00:00:00Z')",
            (t["tenant_id"],),
        )
    _run(since, ["DEFAULT_PARTITION_HIT"])
    alerts = _alerts("DEFAULT_PARTITION_HIT", "DEFAULT_PARTITION_HIT|%")
    assert len(alerts) == 1 and alerts[0][0] == "LOW" and alerts[0][1] == "NONE"
    assert _run(since, ["DEFAULT_PARTITION_HIT"]).created == []


# -------------------------------------------------------- engine robustness
def test_failing_rule_does_not_stop_other_rules():
    ip = _unique_ip()
    since = _max_log_id()
    _auth_fail(ip, _prefixes(10, 700))

    def _boom(conn, rule, since_id, upper_id):
        raise RuntimeError("simulated rule failure")

    result = run_rules_cycle(
        since_log_id=since,
        rule_ids=["EXFIL_BURST", "BRUTE_FORCE_IP"],
        allowlist=LOCAL_ALLOWLIST,
        dry_run=False,
        signing_key=load_siem_row_signing_key(),
        runners={**RULE_RUNNERS, "EXFIL_BURST": _boom},
    )
    assert "EXFIL_BURST" in result.errors and "simulated rule failure" in result.errors["EXFIL_BURST"]
    assert "BRUTE_FORCE_IP" in result.rules_run
    assert len(_alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}|%")) == 1


def test_siem_state_cursor_persists_and_restart_does_not_duplicate_alerts():
    ip = _unique_ip()
    with _connect(SUPERUSER) as su:
        su.execute("DELETE FROM siem_state")
        su.execute(
            "INSERT INTO siem_state (rule_id, last_processed_log_id) "
            "SELECT rule_id, (SELECT coalesce(max(log_id), 0) FROM audit_logs) FROM detection_rules"
        )
    _auth_fail(ip, _prefixes(10, 800))
    max_before_cycle = _max_log_id()
    kwargs = dict(
        rule_ids=["BRUTE_FORCE_IP"], allowlist=LOCAL_ALLOWLIST, dry_run=False,
        signing_key=load_siem_row_signing_key(),
    )
    first = run_rules_cycle(**kwargs)
    assert len(first.created) == 1
    with _connect(SUPERUSER) as su:
        cursor = su.execute(
            "SELECT last_processed_log_id FROM siem_state WHERE rule_id = 'BRUTE_FORCE_IP'"
        ).fetchone()[0]
    assert cursor >= max_before_cycle
    # "restart": rescans the recent window, the deterministic dedup_key prevents a repeat alert
    restarted = run_rules_cycle(first_cycle=True, **kwargs)
    assert restarted.created == []
    assert len(_alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}|%")) == 1


# --------------------------------------------------------------------- LISTEN
def test_worker_reacts_to_listen_notify_within_two_seconds(tmp_path):
    ip = _unique_ip()
    with _connect(SUPERUSER) as su:
        su.execute("DELETE FROM siem_state")
        su.execute(
            "INSERT INTO siem_state (rule_id, last_processed_log_id) "
            "SELECT rule_id, (SELECT coalesce(max(log_id), 0) FROM audit_logs) FROM detection_rules"
        )

    stop = threading.Event()
    worker = threading.Thread(
        target=run_loop,
        kwargs=dict(
            rule_interval_override=60.0,  # periodic pass is far away: only NOTIFY can wake it
            debounce_override=0.1,
            tick_sleep=0.2,
            anchor_file=tmp_path / "a.jsonl",
            stop_when=stop.is_set,
            register_signals=False,
            anchoring_enabled=False,
            verification_enabled=False,
            allowlist=LOCAL_ALLOWLIST,
            dry_run=False,
        ),
        daemon=True,
    )
    worker.start()
    try:
        time.sleep(1.0)  # let the first (empty) rule pass finish and LISTEN be active
        _auth_fail(ip, _prefixes(10, 900))
        started = time.monotonic()
        while time.monotonic() - started < 6.0:
            if _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}|%"):
                break
            time.sleep(0.05)
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        worker.join(timeout=5.0)

    assert _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}|%"), "worker never reacted to NOTIFY"
    assert elapsed <= 2.0, f"worker reacted too slowly: {elapsed:.2f}s"
    assert _ip_blocked(ip)
