"""F6 SIEM detection rules, active response, signing, and LISTEN worker tests."""
from datetime import datetime, timezone
import random
import threading
import time
import uuid

import httpx
import psycopg
import pytest
import pytest_asyncio

from app.core.db import close_pool, init_pool
from app.core.security import generate_api_key
from app.main import app
from app.siem.chain_hash import (
    SYSTEM_CHAIN_ID,
    compute_entry_hash,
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
            signed_at = datetime.now(timezone.utc)
            sig = sign_audit_row_fields(
                signed_at=signed_at, signer="api", event_id=event_id, tenant_id=tenant["tenant_id"],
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
                        ip_address, user_agent, request_id, event_id, signer, app_sig, signed_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, 'api', %s, %s)
                    """,
                    (tenant["tenant_id"], tenant["user_id"], tenant["key_id"], action,
                     target, ip, ua, req_id, event_id, sig, signed_at),
                )


def _auth_fail(ip: str, prefixes: list[str]) -> None:
    with _connect("vault_app_role") as conn:
        for prefix in prefixes:
            event_id, req_id = uuid.uuid4(), uuid.uuid4()
            signed_at = datetime.now(timezone.utc)
            sig = sign_audit_row_fields(
                signed_at=signed_at, signer="api", event_id=event_id, tenant_id=None, actor_id=None, api_key_id=None,
                action_type="AUTH_FAIL", target_resource=f"key_prefix:{prefix}",
                ip_address=ip, user_agent="siem-test", request_id=req_id,
            )
            with conn.transaction():
                conn.execute(
                    "SELECT log_auth_failure(%s, %s, %s, %s, %s, %s, %s)",
                    (ip, "siem-test", prefix, req_id, sig, event_id, signed_at),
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
            "SELECT 1 FROM blocked_ips WHERE %s::inet <<= ip_address "
            "AND (blocked_until IS NULL OR blocked_until > now())",
            (ip,),
        ).fetchone()
    return row is not None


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
    like = f"BRUTE_FORCE_IP|{ip}/32|%"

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
            (SYSTEM_CHAIN_ID, f"IP_BLOCKED:ip:{ip}/32"),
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
    allowed_alert = _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{allowed_ip}/32|%")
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
    assert _alerts("CRED_STUFFING", f"CRED_STUFFING|{same_prefix_ip}/32|%") == []
    assert _alerts("CRED_STUFFING", f"CRED_STUFFING|{spray_ip}/32|%") == []  # 4 < 5

    _auth_fail(spray_ip, _prefixes(1, 600))  # 5th distinct prefix
    _run(since, ["CRED_STUFFING"])
    alerts = _alerts("CRED_STUFFING", f"CRED_STUFFING|{spray_ip}/32|%")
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
    assert len(_alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}/32|%")) == 1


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
    assert len(_alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}/32|%")) == 1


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
            if _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}/32|%"):
                break
            time.sleep(0.05)
        elapsed = time.monotonic() - started
    finally:
        stop.set()
        worker.join(timeout=5.0)

    assert _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{ip}/32|%"), "worker never reacted to NOTIFY"
    assert elapsed <= 2.0, f"worker reacted too slowly: {elapsed:.2f}s"
    assert _ip_blocked(ip)


# ========================================================= F6 AUDIT FIXES (A1-A3)
def test_p1_replayed_or_forged_evidence_suppresses_action_and_emits_evidence_tampered(make_tenant):
    """A1/P1: 3 genuine READs + 10 replica-mode replays (threshold 5) must NOT revoke the key."""
    innocent = make_tenant(threshold=5)
    since = _max_log_id()
    _insert_signed(innocent, "READ", 3)

    # Rogue DBA replays the last genuine READ row 10 times via session_replication_role = replica,
    # keeping chain_seq, prev_hash, curr_hash, and chain_head cryptographically consistent.
    with _connect(SUPERUSER) as su:
        src = su.execute(
            """
            SELECT tenant_id, actor_id, api_key_id, action_type, target_resource,
                   pg_catalog.host(ip_address), user_agent, request_id, signer, event_id, app_sig, signed_at
            FROM audit_logs
            WHERE chain_id = %s
            ORDER BY chain_seq DESC LIMIT 1
            """,
            (innocent["tenant_id"],),
        ).fetchone()
        head_seq, head_hash = su.execute(
            "SELECT last_seq, last_hash FROM chain_head WHERE chain_id = %s",
            (innocent["tenant_id"],),
        ).fetchone()
        cur_seq, cur_hash = int(head_seq), bytes(head_hash)

        with su.transaction():
            su.execute("SET LOCAL session_replication_role = replica")
            for _ in range(10):
                cur_seq += 1
                now_ts = datetime.now(timezone.utc)
                new_hash = compute_entry_hash(
                    chain_id=innocent["tenant_id"],
                    chain_seq=cur_seq,
                    tenant_id=src[0],
                    actor_id=src[1],
                    api_key_id=src[2],
                    action_type=src[3],
                    target_resource=src[4],
                    ip_host=src[5],
                    user_agent=src[6],
                    request_id=src[7],
                    created_at=now_ts,
                    prev_hash=cur_hash,
                    signer=src[8],
                    event_id=src[9],
                    app_sig=bytes(src[10]),
                )
                su.execute(
                    """
                    INSERT INTO audit_logs (
                        chain_id, chain_seq, tenant_id, actor_id, api_key_id, action_type,
                        target_resource, ip_address, user_agent, request_id,
                        signer, event_id, app_sig, prev_hash, curr_hash, created_at, signed_at
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    """,
                    (
                        innocent["tenant_id"], cur_seq, src[0], src[1], src[2], src[3],
                        src[4], src[5], src[6], src[7], src[8], src[9], bytes(src[10]),
                        cur_hash, new_hash, now_ts, src[11],
                    ),
                )
                cur_hash = new_hash
            su.execute(
                "UPDATE chain_head SET last_seq = %s, last_hash = %s WHERE chain_id = %s",
                (cur_seq, cur_hash, innocent["tenant_id"]),
            )

    res = _run(since, ["EXFIL_BURST"])
    assert _key_revoked(innocent["key_id"]) is False, "Innocent user's API key must NOT be revoked!"
    assert _alerts("EXFIL_BURST", f"EXFIL_BURST|{innocent['tenant_id']}:%") == []

    tampered = _alerts("EVIDENCE_TAMPERED", f"EVIDENCE_TAMPERED|EXFIL_BURST|{innocent['tenant_id']}:%")
    assert len(tampered) == 1
    sev, action_taken, ev = tampered[0]
    assert sev == "CRITICAL"
    assert action_taken == "SUPPRESSED_TAMPERED_EVIDENCE"
    assert ev["verified_unique_count"] == 3
    assert len(ev["replayed_log_ids"]) == 10
    assert len(res.created) == 1 and res.created[0].rule_id == "EVIDENCE_TAMPERED"

    # Also verify a forged signature row (invalid 64-byte app_sig) suppresses revocation.
    framed = make_tenant(threshold=5)
    since_framed = _max_log_id()
    _insert_signed(framed, "READ", 5)
    with _connect(SUPERUSER) as su:
        h_seq, h_hash = su.execute(
            "SELECT last_seq, last_hash FROM chain_head WHERE chain_id = %s",
            (framed["tenant_id"],),
        ).fetchone()
        f_seq = int(h_seq) + 1
        f_ts = datetime.now(timezone.utc)
        fake_sig = b"\xaa" * 64
        f_eid, f_req = uuid.uuid4(), uuid.uuid4()
        f_hash = compute_entry_hash(
            chain_id=framed["tenant_id"], chain_seq=f_seq, tenant_id=framed["tenant_id"],
            actor_id=framed["user_id"], api_key_id=framed["key_id"], action_type="READ",
            target_resource="forged-secret", ip_host="10.77.0.1", user_agent="forged",
            request_id=f_req, created_at=f_ts, prev_hash=bytes(h_hash),
            signer="api", event_id=f_eid, app_sig=fake_sig,
        )
        with su.transaction():
            su.execute("SET LOCAL session_replication_role = replica")
            su.execute(
                """
                INSERT INTO audit_logs (
                    chain_id, chain_seq, tenant_id, actor_id, api_key_id, action_type,
                    target_resource, ip_address, user_agent, request_id,
                    signer, event_id, app_sig, prev_hash, curr_hash, created_at
                )
                VALUES (%s, %s, %s, %s, %s, 'READ', 'forged-secret', '10.77.0.1', 'forged',
                        %s, 'api', %s, %s, %s, %s, %s)
                """,
                (
                    framed["tenant_id"], f_seq, framed["tenant_id"], framed["user_id"],
                    framed["key_id"], f_req, f_eid, fake_sig, bytes(h_hash), f_hash, f_ts,
                ),
            )
            su.execute(
                "UPDATE chain_head SET last_seq = %s, last_hash = %s WHERE chain_id = %s",
                (f_seq, f_hash, framed["tenant_id"]),
            )
    _run(since_framed, ["EXFIL_BURST"])
    assert _key_revoked(framed["key_id"]) is False
    forged_alerts = _alerts("EVIDENCE_TAMPERED", f"EVIDENCE_TAMPERED|EXFIL_BURST|{framed['tenant_id']}:%")
    assert len(forged_alerts) == 1 and len(forged_alerts[0][2]["forged_log_ids"]) == 1

    # Meanwhile, 6 genuine READs (> threshold 5) DO trigger EXFIL_BURST and revoke the key.
    legit_burst = make_tenant(threshold=5)
    since_legit = _max_log_id()
    _insert_signed(legit_burst, "READ", 6)
    _run(since_legit, ["EXFIL_BURST"])
    assert _key_revoked(legit_burst["key_id"]) is True
    assert len(_alerts("EXFIL_BURST", f"EXFIL_BURST|{legit_burst['tenant_id']}:%")) == 1


@pytest.mark.asyncio
async def test_p2_ipv6_slash64_rotation_detected_and_entire_slash64_blocked(make_tenant, api_pool):
    """A2/P2: 30 distinct IPv6 addresses in one /64 trigger BRUTE_FORCE_IP and block the whole /64."""
    t = make_tenant()
    seg = random.randint(0x1000, 0x7FFF)
    attacker_prefix = f"2001:db8:cafe:{seg:x}"
    other_prefix = f"2001:db8:cafe:{seg + 1:x}"
    allowed_prefix = f"2001:db8:cafe:{seg + 2:x}"

    since = _max_log_id()
    # 30 AUTH_FAIL events, each from a DIFFERENT /128 host inside the same /64.
    for i in range(1, 31):
        _auth_fail(f"{attacker_prefix}::{i:x}", [f"v6bf{i:04x}"])
    for i in range(1, 12):
        _auth_fail(f"{allowed_prefix}::{i:x}", [f"v6al{i:04x}"])

    _run(
        since,
        ["BRUTE_FORCE_IP"],
        allowlist=f"{LOCAL_ALLOWLIST},2001:db8:cafe:{seg + 2:x}::/64",
    )

    alerts = _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{attacker_prefix}::/64|%")
    assert len(alerts) == 1 and alerts[0][0] == "HIGH" and alerts[0][1] == "IP_BLOCKED"

    allowed_alerts = _alerts("BRUTE_FORCE_IP", f"BRUTE_FORCE_IP|{allowed_prefix}::/64|%")
    assert len(allowed_alerts) == 1 and allowed_alerts[0][1] == "ALLOWLISTED"

    # A brand-new 31st address in the blocked /64 gets 403, while a different /64 gets 200.
    brand_new_in_same_64 = f"{attacker_prefix}::dead:beef"
    different_64_addr = f"{other_prefix}::1"
    allowlisted_64_addr = f"{allowed_prefix}::9999"

    assert _ip_blocked(brand_new_in_same_64) is True
    assert _ip_blocked(different_64_addr) is False
    assert _ip_blocked(allowlisted_64_addr) is False

    async with _client(brand_new_in_same_64) as client:
        resp = await client.get("/v1/whoami", headers={"X-API-Key": t["raw_key"]})
        assert resp.status_code == 403
    async with _client(different_64_addr) as client:
        resp = await client.get("/v1/whoami", headers={"X-API-Key": t["raw_key"]})
        assert resp.status_code == 200
    async with _client(allowlisted_64_addr) as client:
        resp = await client.get("/v1/whoami", headers={"X-API-Key": t["raw_key"]})
        assert resp.status_code == 200


def test_p3_late_committing_row_caught_after_300_commits(make_tenant):
    """A3/P3: An uncommitted INTEGRITY row followed by 300 committed rows is still caught on commit."""
    delayed_tenant = make_tenant(threshold=5000)
    noise_tenant = make_tenant(threshold=5000)
    secret_id = uuid.uuid4()

    with _connect(SUPERUSER) as su:
        su.execute("DELETE FROM siem_state")
        su.execute(
            "INSERT INTO siem_state (rule_id, last_processed_log_id) "
            "SELECT rule_id, (SELECT coalesce(max(log_id), 0) FROM audit_logs) FROM detection_rules"
        )

    # Open an uncommitted transaction on `delayed_tenant` that inserts an INTEGRITY_FAILURE row
    # (getting an early `log_id` and `created_at = clock_timestamp()`).
    delayed_conn = _connect("vault_app_role")
    try:
        ev_id, req_id = uuid.uuid4(), uuid.uuid4()
        target = f"integrity:{secret_id}"
        signed_at = datetime.now(timezone.utc)
        sig = sign_audit_row_fields(
            signed_at=signed_at,
            signer="api",
            event_id=ev_id,
            tenant_id=delayed_tenant["tenant_id"],
            actor_id=delayed_tenant["user_id"],
            api_key_id=delayed_tenant["key_id"],
            action_type="ADMIN",
            target_resource=target,
            ip_address="10.77.0.1",
            user_agent="siem-test",
            request_id=req_id,
        )
        delayed_conn.execute(
            "SELECT set_config('app.current_tenant_id', %s, true)",
            (str(delayed_tenant["tenant_id"]),),
        )
        delayed_conn.execute(
            """
            INSERT INTO audit_logs (
                tenant_id, actor_id, api_key_id, action_type, target_resource,
                ip_address, user_agent, request_id, event_id, signer, app_sig, signed_at
            )
            VALUES (%s, %s, %s, 'ADMIN', %s, '10.77.0.1', 'siem-test', %s, %s, 'api', %s, %s)
            """,
            (
                delayed_tenant["tenant_id"],
                delayed_tenant["user_id"],
                delayed_tenant["key_id"],
                target,
                req_id,
                ev_id,
                sig,
                signed_at,
            ),
        )
        # Do NOT commit `delayed_conn` yet! Commit 300 rows on `noise_tenant` (exceeding old RESCAN_MARGIN=200).
        _insert_signed(noise_tenant, "READ", 300)

        # Cycle 1 advances `siem_state.last_processed_log_id` past all 300 noise rows.
        cycle_1 = run_rules_cycle(
            rule_ids=["INTEGRITY_FAILURE"],
            allowlist=LOCAL_ALLOWLIST,
            dry_run=False,
            signing_key=load_siem_row_signing_key(),
        )
        assert cycle_1.created == []

        # Now commit the delayed transaction (< MAX_TX_SECONDS = 30s).
        delayed_conn.commit()
    finally:
        delayed_conn.close()

    # Cycle 2 uses `siem_state` + time-bounded lookback and MUST catch the late-committed row.
    cycle_2 = run_rules_cycle(
        rule_ids=["INTEGRITY_FAILURE"],
        allowlist=LOCAL_ALLOWLIST,
        dry_run=False,
        signing_key=load_siem_row_signing_key(),
    )
    assert len(cycle_2.created) == 1 and cycle_2.created[0].rule_id == "INTEGRITY_FAILURE"
    alerts = _alerts(
        "INTEGRITY_FAILURE", f"INTEGRITY_FAILURE|{delayed_tenant['tenant_id']}:{target}|%"
    )
    assert len(alerts) == 1 and alerts[0][0] == "CRITICAL"


def test_p3_vault_app_role_idle_in_transaction_timeout_enforced_at_30s():
    """A3: PostgreSQL terminates `vault_app_role` transactions left idle past 30 seconds."""
    conn = _connect("vault_app_role")
    try:
        idle_cfg = conn.execute("SHOW idle_in_transaction_session_timeout").fetchone()[0]
        stmt_cfg = conn.execute("SHOW statement_timeout").fetchone()[0]
        assert idle_cfg == "30s"
        assert stmt_cfg == "30s"

        # Leave an explicit transaction open and idle past the 30-second role limit.
        conn.execute("SELECT 1")
        assert conn.info.transaction_status == psycopg.pq.TransactionStatus.INTRANS
        time.sleep(31.0)
        with pytest.raises((psycopg.OperationalError, psycopg.errors.IdleInTransactionSessionTimeout)):
            conn.execute("SELECT 1")
    finally:
        conn.close()


def test_moved_timestamps_do_not_frame_an_innocent_actor(make_tenant):
    """A4: genuine signed READs whose `created_at` a rogue DBA moved must not revoke the key."""
    innocent = make_tenant(threshold=5)
    since = _max_log_id()
    _insert_signed(innocent, "READ", 8)
    with _connect(SUPERUSER) as su:
        su.execute(
            "UPDATE audit_logs SET created_at = created_at - interval '10 minutes' WHERE tenant_id = %s",
            (innocent["tenant_id"],),
        )

    _run(since, ["EXFIL_BURST"])

    with _connect(SUPERUSER) as su:
        revoked = su.execute(
            "SELECT is_revoked FROM api_keys WHERE key_id = %s", (innocent["key_id"],)
        ).fetchone()[0]
    assert revoked is False
    assert _alerts("EVIDENCE_TAMPERED", f"%{innocent['tenant_id']}%")
