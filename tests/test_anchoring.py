"""F5 external Ed25519 anchoring, 8-point chain verifier, tripwire, and Rogue DBA tests."""
import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import time
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from app.siem.anchor import anchor_once, load_public_key, load_signing_key
from app.siem.anchor import main as anchor_cli_main
from app.siem.chain_hash import (
    SYSTEM_CHAIN_ID,
    compute_entry_hash,
    compute_genesis_hash,
    init_row_signing_key,
    load_row_public_key,
    load_row_signing_key,
    set_row_signing_key,
    sign_audit_row_fields,
)
from app.siem.verifier import main as verifier_cli_main
from app.siem.verifier import verify_all_chains
from app.siem.worker import run_loop
from conftest import SUPERUSER, _connect


def _make_ed25519_pair() -> tuple[str, str]:
    sk = Ed25519PrivateKey.generate()
    pk = sk.public_key()
    sk_b64 = base64.b64encode(
        sk.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption(),
        )
    ).decode("ascii")
    pk_b64 = base64.b64encode(
        pk.public_bytes(
            serialization.Encoding.Raw,
            serialization.PublicFormat.Raw,
        )
    ).decode("ascii")
    return sk_b64, pk_b64


@pytest.fixture
def anchor_env(tmp_path, monkeypatch):
    """Isolated anchor Ed25519 key pair + temporary `anchors.jsonl`, using configured row keys."""
    sk_b64, pk_b64 = _make_ed25519_pair()
    anchor_path = tmp_path / "anchors" / "anchors.jsonl"
    monkeypatch.setenv("ANCHOR_SIGNING_KEY", sk_b64)
    monkeypatch.setenv("ANCHOR_PUBLIC_KEY", pk_b64)
    monkeypatch.setenv("ANCHOR_FILE_PATH", str(anchor_path))

    row_sk = init_row_signing_key(load_row_signing_key())
    row_pk = load_row_public_key()
    try:
        yield {
            "anchor_file": anchor_path,
            "sk_b64": sk_b64,
            "pk_b64": pk_b64,
            "signing_key": load_signing_key(sk_b64),
            "public_key": load_public_key(pk_b64),
            "row_signing_key": row_sk,
            "row_public_key": row_pk,
        }
    finally:
        set_row_signing_key(None)


def _seed_tenant_audit_rows(
    tenant_id: uuid.UUID,
    count: int,
    *,
    ip_address: str = "10.10.0.1",
) -> list[int]:
    """Insert `count` API-signed committed audit rows for `tenant_id` as `vault_app_role`."""
    with _connect("vault_app_role") as app_conn:
        for idx in range(count):
            target = f"secret-{idx + 1}"
            ua = f"AnchorTest/{idx + 1}"
            req_id = uuid.uuid4()
            event_id = uuid.uuid4()
            signed_at = datetime.now(timezone.utc)
            app_sig = sign_audit_row_fields(
                signed_at=signed_at,
                signer="api",
                event_id=event_id,
                tenant_id=tenant_id,
                actor_id=None,
                api_key_id=None,
                action_type="READ",
                target_resource=target,
                ip_address=ip_address,
                user_agent=ua,
                request_id=req_id,
            )
            with app_conn.transaction():
                app_conn.execute(
                    "SELECT set_config('app.current_tenant_id', %s, true)",
                    (str(tenant_id),),
                )
                app_conn.execute(
                    """
                    INSERT INTO audit_logs (
                        tenant_id, action_type, target_resource, ip_address,
                        user_agent, request_id, event_id, signer, app_sig, signed_at
                    )
                    VALUES (%s, 'READ', %s, %s, %s, %s, %s, 'api', %s, %s)
                    """,
                    (tenant_id, target, ip_address, ua, req_id, event_id, app_sig, signed_at),
                )

    with _connect(SUPERUSER) as su:
        log_ids = [
            int(r[0])
            for r in su.execute(
                "SELECT log_id FROM audit_logs WHERE chain_id = %s ORDER BY chain_seq ASC",
                (tenant_id,),
            ).fetchall()
        ]
    return log_ids


def _cleanup_chain(tenant_id: uuid.UUID) -> None:
    with _connect(SUPERUSER) as su:
        su.execute("DELETE FROM security_alerts WHERE dedup_key LIKE %s", (f"{tenant_id}|%",))
        su.execute("DELETE FROM chain_anchors WHERE chain_id = %s", (tenant_id,))
        su.execute("DELETE FROM audit_logs WHERE chain_id = %s", (tenant_id,))
        su.execute("DELETE FROM chain_head WHERE chain_id = %s", (tenant_id,))


def _reset_system_chain_and_mirrors() -> None:
    """Ensure no stale `SYSTEM_CHAIN_ID` rows or `chain_anchors` mirrors interfere across suites."""
    with _connect(SUPERUSER) as su:
        su.execute(
            "DELETE FROM security_alerts WHERE dedup_key LIKE %s OR dedup_key LIKE %s",
            (f"{SYSTEM_CHAIN_ID}|%", "GLOBAL|%"),
        )
        su.execute("DELETE FROM chain_anchors WHERE chain_id = %s", (SYSTEM_CHAIN_ID,))
        su.execute("DELETE FROM audit_logs WHERE chain_id = %s", (SYSTEM_CHAIN_ID,))
        su.execute("DELETE FROM chain_head WHERE chain_id = %s", (SYSTEM_CHAIN_ID,))


def _tenant_violations(report, tenant_id: uuid.UUID):
    return [v for v in report.violations if v.chain_id == tenant_id]


# ------------------------------------------- baseline & unchanged-chain skip
def test_clean_chain_and_anchor_produce_zero_alerts_and_skip_unchanged(anchor_env):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 4)

        assert anchor_cli_main(["--once", "--anchor-file", str(anchor_env["anchor_file"])]) == 0
        lines_first = anchor_env["anchor_file"].read_text(encoding="utf-8").splitlines()
        assert any(str(tid) in ln for ln in lines_first)

        # Second pass with no new rows writes zero duplicate anchors.
        written_again = anchor_once(anchor_file=anchor_env["anchor_file"])
        assert [r for r in written_again if r.chain_id == tid] == []
        assert (
            anchor_env["anchor_file"].read_text(encoding="utf-8").splitlines() == lines_first
        )

        # Append two more rows after the anchor -> incremental & full CLI verifiers both pass.
        _seed_tenant_audit_rows(tid, 2)
        assert verifier_cli_main(["--anchor-file", str(anchor_env["anchor_file"])]) == 0
        assert verifier_cli_main(["--full", "--anchor-file", str(anchor_env["anchor_file"])]) == 0

        with _connect(SUPERUSER) as su:
            alert_count = su.execute(
                "SELECT count(*) FROM security_alerts WHERE dedup_key LIKE %s",
                (f"{tid}|%",),
            ).fetchone()[0]
        assert alert_count == 0
    finally:
        _cleanup_chain(tid)


# ------------------------------------ (a) middle row DELETE -> seq gap (#1)
def test_a_rogue_dba_middle_row_delete_reports_exact_missing_seq(anchor_env):
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 4)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        with _connect(SUPERUSER) as su:
            su.execute(
                "DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq = 2",
                (tid,),
            )

        report = verify_all_chains(full=True, anchor_file=anchor_env["anchor_file"])
        tv = _tenant_violations(report, tid)
        gap = [v for v in tv if v.violation_type == "SEQ_GAP"]
        assert len(gap) == 1
        assert gap[0].check_number == 1
        assert gap[0].chain_seq == 2

        with _connect(SUPERUSER) as su:
            alert = su.execute(
                "SELECT rule_id, severity, evidence FROM security_alerts WHERE dedup_key = %s",
                (f"{tid}|SEQ_GAP|2",),
            ).fetchone()
        assert alert[0] == "CHAIN_INTEGRITY"
        assert alert[1] == "CRITICAL"
        assert alert[2]["chain_seq"] == 2
        assert alert[2]["violation_type"] == "SEQ_GAP"
    finally:
        _cleanup_chain(tid)


# ---------------------------- (b) column UPDATE -> hash mismatch (#3 log_id)
def test_b_rogue_dba_ip_update_reports_exact_tampered_log_id(anchor_env):
    tid = uuid.uuid4()
    try:
        log_ids = _seed_tenant_audit_rows(tid, 3)
        anchor_once(anchor_file=anchor_env["anchor_file"])
        tampered_log_id = log_ids[1]  # chain_seq = 2

        with _connect(SUPERUSER) as su:
            su.execute(
                "UPDATE audit_logs SET ip_address = '198.51.100.250' WHERE log_id = %s",
                (tampered_log_id,),
            )

        report = verify_all_chains(full=True, anchor_file=anchor_env["anchor_file"])
        tv = _tenant_violations(report, tid)
        mismatches = [v for v in tv if v.violation_type == "HASH_MISMATCH"]
        assert len(mismatches) == 1
        assert mismatches[0].check_number == 3
        assert mismatches[0].log_id == tampered_log_id
        assert mismatches[0].chain_seq == 2

        with _connect(SUPERUSER) as su:
            alert = su.execute(
                "SELECT evidence FROM security_alerts WHERE dedup_key = %s",
                (f"{tid}|HASH_MISMATCH|2",),
            ).fetchone()[0]
        assert alert["log_id"] == tampered_log_id
    finally:
        _cleanup_chain(tid)


# ------ (c) delete + full Python hash recomputation -> ONLY check #4 catches
def test_c_rogue_dba_delete_and_full_recompute_passes_checks_1_to_3_caught_only_by_check_4(
    anchor_env,
):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        # 1. Create seq 1..3 and anchor at seq = 3.
        _seed_tenant_audit_rows(tid, 3)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        # 2. Append seq = 4 so after deleting 1 row and renumbering, max_seq stays 3 (== anchor seq 3).
        _seed_tenant_audit_rows(tid, 1)

        # 3. Rogue DBA deletes seq = 2, renumbers seq 3->2 and 4->3 (keeping each row's valid app_sig!),
        #    and recomputes every hash (and resets chain_anchors to 3 so tripwire doesn't fire)!
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq = 2", (tid,))
            remaining = su.execute(
                """
                SELECT log_id, created_at, tenant_id, actor_id, api_key_id,
                       action_type, target_resource, pg_catalog.host(ip_address),
                       user_agent, request_id, signer, event_id, app_sig
                FROM audit_logs
                WHERE chain_id = %s
                ORDER BY chain_seq ASC
                """,
                (tid,),
            ).fetchall()

            prev_h = compute_genesis_hash(tid)
            for new_seq, row in enumerate(remaining, start=1):
                (
                    log_id,
                    created_at,
                    t_id,
                    actor_id,
                    key_id,
                    action,
                    target,
                    ip_host,
                    ua,
                    req_id,
                    row_signer,
                    row_event_id,
                    app_sig,
                ) = row
                sig_bytes = bytes(app_sig) if app_sig is not None else None
                new_curr = compute_entry_hash(
                    chain_id=tid,
                    chain_seq=new_seq,
                    tenant_id=t_id,
                    actor_id=actor_id,
                    api_key_id=key_id,
                    action_type=action,
                    target_resource=target,
                    ip_host=ip_host,
                    user_agent=ua,
                    request_id=req_id,
                    created_at=created_at,
                    prev_hash=prev_h,
                    signer=row_signer,
                    event_id=row_event_id,
                    app_sig=sig_bytes,
                )
                su.execute(
                    """
                    UPDATE audit_logs
                    SET chain_seq = %s,
                        prev_hash = %s,
                        curr_hash = %s
                    WHERE log_id = %s
                      AND created_at = %s
                    """,
                    (new_seq, prev_h, new_curr, log_id, created_at),
                )
                prev_h = new_curr

            su.execute(
                "UPDATE chain_head SET last_seq = 3, last_hash = %s WHERE chain_id = %s",
                (prev_h, tid),
            )

        # Verify in `--full` mode: Checks 1, 2, 3, 5, 6, 7, 8 ALL PASS; ONLY Check 4 catches it!
        full_report = verify_all_chains(full=True, anchor_file=anchor_env["anchor_file"])
        for chk in (1, 2, 3, 5, 6, 7, 8):
            assert full_report.checks_passed[chk] is True
        assert full_report.checks_passed[4] is False

        tv = _tenant_violations(full_report, tid)
        assert len(tv) == 1
        assert tv[0].check_number == 4
        assert tv[0].violation_type == "ANCHOR_MISMATCH"
        assert tv[0].chain_seq == 3

        # Incremental mode starting from the external anchor catches it as well.
        inc_report = verify_all_chains(full=False, anchor_file=anchor_env["anchor_file"])
        inc_tv = _tenant_violations(inc_report, tid)
        assert [v.violation_type for v in inc_tv] == ["ANCHOR_MISMATCH"]
    finally:
        _cleanup_chain(tid)


# --------------------------------------- (d) tail truncation -> check #5
def test_d_rogue_dba_tail_truncation_caught_by_check_5(anchor_env):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 5)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        # Rogue DBA deletes the last 2 rows (seq 4 and 5); remaining prefix 1..3 is self-consistent.
        with _connect(SUPERUSER) as su:
            su.execute(
                "DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq > 3",
                (tid,),
            )

        for full_flag in (False, True):
            report = verify_all_chains(full=full_flag, anchor_file=anchor_env["anchor_file"])
            assert report.checks_passed[1] is True
            assert report.checks_passed[2] is True
            assert report.checks_passed[3] is True
            assert report.checks_passed[8] is True
            assert report.checks_passed[5] is False
            tv = _tenant_violations(report, tid)
            assert [v.violation_type for v in tv] == ["TRUNCATION"]
            assert tv[0].chain_seq == 5
    finally:
        _cleanup_chain(tid)


# -------------------------- (e) anchors.jsonl tampered / deleted -> check #6
def test_e_anchor_file_line_modification_and_line_deletion_caught_by_check_6(
    anchor_env, tmp_path
):
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 2)
        anchor_once(anchor_file=anchor_env["anchor_file"])
        _seed_tenant_audit_rows(tid, 2)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        original_lines = anchor_env["anchor_file"].read_text(encoding="utf-8").splitlines()
        assert len(original_lines) >= 2

        # Case e1: Modify `curr_hash_hex` in the last line -> breaks Ed25519 signature.
        modified_file = tmp_path / "modified_anchors.jsonl"
        tampered_obj = json.loads(original_lines[-1])
        tampered_obj["curr_hash_hex"] = "f" * 64
        mod_lines = [
            *original_lines[:-1],
            json.dumps(tampered_obj, sort_keys=True, separators=(",", ":")),
        ]
        modified_file.write_text("\n".join(mod_lines) + "\n", encoding="utf-8")

        rep_mod = verify_all_chains(full=False, anchor_file=modified_file, emit_alerts=False)
        assert rep_mod.checks_passed[6] is False
        assert any(v.violation_type == "ANCHOR_FILE_TAMPER" for v in rep_mod.violations)

        # Case e2: Delete the first line (caught via broken `prev_anchor_hash` linkage!).
        deleted_line_file = tmp_path / "deleted_line_anchors.jsonl"
        deleted_line_file.write_text("\n".join(original_lines[1:]) + "\n", encoding="utf-8")

        rep_del = verify_all_chains(full=False, anchor_file=deleted_line_file, emit_alerts=False)
        assert rep_del.checks_passed[6] is False
        assert any(
            v.violation_type == "ANCHOR_FILE_TAMPER" and "prev_anchor_hash" in v.detail
            for v in rep_del.violations
        )
    finally:
        _cleanup_chain(tid)


# -------------------------------------- (f) trigger disabled -> check #7
def test_f_disabled_hash_chain_trigger_caught_by_check_7(anchor_env):
    _reset_system_chain_and_mirrors()
    try:
        with _connect(SUPERUSER) as su:
            su.execute("ALTER TABLE audit_logs DISABLE TRIGGER trg_audit_logs_hash_chain")

        report = verify_all_chains(full=False, anchor_file=anchor_env["anchor_file"])
        assert report.checks_passed[7] is False
        trig_violations = [v for v in report.violations if v.violation_type == "TRIGGER_DISABLED"]
        assert len(trig_violations) >= 1
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("ALTER TABLE audit_logs ENABLE TRIGGER trg_audit_logs_hash_chain")
            su.execute("DELETE FROM security_alerts WHERE dedup_key LIKE 'GLOBAL|TRIGGER_DISABLED|%'")

    clean_after = verify_all_chains(full=False, anchor_file=anchor_env["anchor_file"])
    assert clean_after.checks_passed[7] is True


# -------------------------------- (g) running verifier twice deduplicates
def test_g_verifier_deduplicates_alerts_across_repeated_runs(anchor_env):
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 3)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq = 3", (tid,))
            su.execute("DELETE FROM security_alerts WHERE dedup_key LIKE %s", (f"{tid}|%",))

        first = verify_all_chains(full=False, anchor_file=anchor_env["anchor_file"])
        second = verify_all_chains(full=False, anchor_file=anchor_env["anchor_file"])

        assert len(_tenant_violations(first, tid)) == 1
        assert len(_tenant_violations(second, tid)) == 1
        assert second.alerts_inserted == 0

        with _connect(SUPERUSER) as su:
            count = su.execute(
                "SELECT count(*) FROM security_alerts WHERE dedup_key = %s",
                (f"{tid}|TRUNCATION|3",),
            ).fetchone()[0]
        assert count == 1
    finally:
        _cleanup_chain(tid)


# --------------------- (h) '::1.2.3.4' IPv6 produces zero false positives
def test_h_ipv4_compatible_ipv6_address_causes_zero_false_positives(anchor_env):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 2, ip_address="::1.2.3.4")
        with _connect(SUPERUSER) as su:
            pg_host = su.execute(
                "SELECT pg_catalog.host(ip_address) FROM audit_logs WHERE chain_id = %s LIMIT 1",
                (tid,),
            ).fetchone()[0]
        assert pg_host == "::1.2.3.4"

        anchor_once(anchor_file=anchor_env["anchor_file"])
        for full_flag in (True, False):
            report = verify_all_chains(full=full_flag, anchor_file=anchor_env["anchor_file"])
            assert _tenant_violations(report, tid) == []
    finally:
        _cleanup_chain(tid)


# --------------------- (i) wrong Ed25519 public key rejects valid anchors
def test_i_wrong_public_key_fails_anchor_signature_verification(anchor_env):
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 2)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        _, wrong_pk_b64 = _make_ed25519_pair()
        wrong_pk = load_public_key(wrong_pk_b64)

        report = verify_all_chains(
            full=False,
            anchor_file=anchor_env["anchor_file"],
            public_key=wrong_pk,
            emit_alerts=False,
        )
        assert report.checks_passed[6] is False
        assert any(v.violation_type == "ANCHOR_FILE_TAMPER" for v in report.violations)
    finally:
        _cleanup_chain(tid)


# -------- (j) tampering with `chain_anchors` DB table does NOT fool verifier
def test_j_rogue_dba_tampering_chain_anchors_table_ignored_in_favor_of_external_file(
    anchor_env,
):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 3)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        # 1. Corrupt hash/signature and downgrade seq in `chain_anchors` while keeping
        #    `audit_logs` & `anchors.jsonl` clean -> 0 false alerts (file is source of truth).
        with _connect(SUPERUSER) as su:
            su.execute(
                "UPDATE chain_anchors SET curr_hash = '\\xdeadbeef', signature = '\\xcafebabe', "
                "chain_seq = 1 WHERE chain_id = %s",
                (tid,),
            )

        clean_report = verify_all_chains(full=True, anchor_file=anchor_env["anchor_file"])
        assert _tenant_violations(clean_report, tid) == []

        # 2. Rogue DBA truncates `audit_logs` AND updates `chain_anchors` to match the truncated state
        #    -> verifier STILL catches TRUNCATION from the external `anchors.jsonl` file!
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq = 3", (tid,))
            row2_hash = su.execute(
                "SELECT curr_hash FROM audit_logs WHERE chain_id = %s AND chain_seq = 2",
                (tid,),
            ).fetchone()[0]
            su.execute(
                "UPDATE chain_anchors SET chain_seq = 2, curr_hash = %s WHERE chain_id = %s",
                (row2_hash, tid),
            )

        caught = verify_all_chains(full=False, anchor_file=anchor_env["anchor_file"])
        assert [v.violation_type for v in _tenant_violations(caught, tid)] == ["TRUNCATION"]
    finally:
        _cleanup_chain(tid)


# ============== F5 review finding #1: pre-anchor edit & periodic full loop
def test_finding_1_pre_anchor_edit_missed_by_incremental_caught_by_full_and_worker_loop(
    anchor_env,
):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        log_ids = _seed_tenant_audit_rows(tid, 4)
        anchor_once(anchor_file=anchor_env["anchor_file"])
        _seed_tenant_audit_rows(tid, 1)  # chain_seq = 5 (post-anchor)

        # Rogue DBA edits `user_agent` on pre-anchor row `chain_seq = 2` without recomputing chain.
        old_log_id = log_ids[1]
        with _connect(SUPERUSER) as su:
            su.execute(
                "UPDATE audit_logs SET user_agent = 'StealthEditedPreAnchor' WHERE log_id = %s",
                (old_log_id,),
            )

        # 1. Known boundary: incremental scan starts at anchor seq=4, so it returns CLEAN.
        inc_report = verify_all_chains(
            full=False, anchor_file=anchor_env["anchor_file"], emit_alerts=False
        )
        assert _tenant_violations(inc_report, tid) == []

        # 2. `--full` scan starts at genesis (seq=1) and catches the tampered row at seq=2.
        full_report = verify_all_chains(
            full=True, anchor_file=anchor_env["anchor_file"], emit_alerts=False
        )
        full_types = {v.violation_type for v in _tenant_violations(full_report, tid)}
        assert "HASH_MISMATCH" in full_types

        # 3. `worker.run_loop` runs incremental first, then hits `FULL_VERIFY_INTERVAL_SECONDS`
        #    and persists the CRITICAL `HASH_MISMATCH` alert into `security_alerts`!
        deadline = time.monotonic() + 1.5

        def _alert_persisted_or_timeout() -> bool:
            if time.monotonic() >= deadline:
                return True
            with _connect(SUPERUSER) as su:
                cnt = su.execute(
                    "SELECT count(*) FROM security_alerts WHERE dedup_key = %s",
                    (f"{tid}|HASH_MISMATCH|2",),
                ).fetchone()[0]
            return cnt > 0

        run_loop(
            anchor_interval_override=30.0,
            verify_interval_override=0.03,
            full_verify_interval_override=0.10,
            anchor_file=anchor_env["anchor_file"],
            tick_sleep=0.02,
            stop_when=_alert_persisted_or_timeout,
            register_signals=False,
            rules_enabled=False,
        )

        with _connect(SUPERUSER) as su:
            persisted = su.execute(
                "SELECT severity, evidence FROM security_alerts WHERE dedup_key = %s",
                (f"{tid}|HASH_MISMATCH|2",),
            ).fetchone()
        assert persisted is not None
        assert persisted[0] == "CRITICAL"
        assert persisted[1]["log_id"] == old_log_id
    finally:
        _cleanup_chain(tid)


# ============ F5 review finding #2: anchor file tail-cut & file deletion
def test_finding_2_anchor_file_tail_truncation_and_deletion_tripwires(anchor_env, tmp_path):
    _reset_system_chain_and_mirrors()

    # Subcase A: Completely empty `audit_logs` + nonexistent anchor file -> 0 false alerts.
    empty_file = tmp_path / "never_created.jsonl"
    empty_report = verify_all_chains(
        full=False,
        anchor_file=empty_file,
        anchor_interval_seconds=1.0,
    )
    assert empty_report.ok is True
    assert empty_report.violations == ()

    tid = uuid.uuid4()
    try:
        # Subcase B: Last N lines deleted from `anchors.jsonl` -> caught by `chain_anchors` tripwire!
        _seed_tenant_audit_rows(tid, 2)
        anchor_once(anchor_file=anchor_env["anchor_file"])  # line 1: seq=2
        _seed_tenant_audit_rows(tid, 2)
        anchor_once(anchor_file=anchor_env["anchor_file"])  # line 2: seq=4 (also in chain_anchors)

        lines = anchor_env["anchor_file"].read_text(encoding="utf-8").splitlines()
        assert len(lines) == 2
        # Delete the last line (line 1 alone has a valid Ed25519 sig & genesis prev_anchor_hash!).
        anchor_env["anchor_file"].write_text(lines[0] + "\n", encoding="utf-8")

        trunc_report = verify_all_chains(full=False, anchor_file=anchor_env["anchor_file"])
        assert trunc_report.checks_passed[6] is False
        trunc_types = [v.violation_type for v in _tenant_violations(trunc_report, tid)]
        assert "ANCHOR_FILE_TRUNCATED" in trunc_types

        # Subcase C: Entire `anchors.jsonl` deleted (even if `chain_anchors` is also wiped!)
        #            while aged rows (> ANCHOR_INTERVAL_SECONDS) exist in `audit_logs`
        #            -> caught as CRITICAL `ANCHOR_FILE_MISSING`!
        anchor_env["anchor_file"].unlink()
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM chain_anchors WHERE chain_id = %s", (tid,))
            # Backdate one row by 120s so it exceeds the 60s anchor interval.
            su.execute(
                "UPDATE audit_logs SET created_at = now() - interval '120 seconds' "
                "WHERE chain_id = %s AND chain_seq = 1",
                (tid,),
            )

        missing_report = verify_all_chains(
            full=False,
            anchor_file=anchor_env["anchor_file"],
            anchor_interval_seconds=60.0,
            emit_alerts=True,
        )
        assert missing_report.checks_passed[6] is False
        assert any(v.violation_type == "ANCHOR_FILE_MISSING" for v in missing_report.violations)
    finally:
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM security_alerts WHERE dedup_key = 'GLOBAL|ANCHOR_FILE_MISSING|0'")
        _cleanup_chain(tid)


# === F5 review finding #3: replica-mode forged tail row -> ONLY check #8
def test_finding_3_replica_mode_forged_tail_row_passes_checks_1_to_7_caught_only_by_check_8(
    anchor_env,
):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        # 1. Seed 2 genuine API-signed rows (seq 1..2) and anchor at seq = 2.
        _seed_tenant_audit_rows(tid, 2)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        # 2. Rogue DBA bypasses `trg_audit_logs_hash_chain` via `SET LOCAL session_replication_role = replica`
        #    (which leaves `pg_trigger.tgenabled = 'O'`), signs a fake row with an attacker-generated
        #    Ed25519 key (since DBA does not have `AUDIT_ROW_SIGNING_KEY`), and computes a 100% valid
        #    SHA-256 `curr_hash` linked cleanly to seq = 2!
        attacker_sk = Ed25519PrivateKey.generate()
        forged_ts = datetime.now(timezone.utc) + timedelta(milliseconds=5)
        forged_req_id = uuid.uuid4()
        forged_event_id = uuid.uuid4()
        fake_sig = sign_audit_row_fields(
            signed_at=forged_ts,
            signer="api",
            event_id=forged_event_id,
            tenant_id=tid,
            actor_id=None,
            api_key_id=None,
            action_type="ADMIN",
            target_resource="forged-clearance",
            ip_host="10.10.0.99",
            user_agent="RogueDBA/Replica",
            request_id=forged_req_id,
            signing_key=attacker_sk,
        )

        with _connect(SUPERUSER) as su:
            seq2_hash = bytes(
                su.execute(
                    "SELECT curr_hash FROM audit_logs WHERE chain_id = %s AND chain_seq = 2",
                    (tid,),
                ).fetchone()[0]
            )
            forged_curr_hash = compute_entry_hash(
                chain_id=tid,
                chain_seq=3,
                tenant_id=tid,
                actor_id=None,
                api_key_id=None,
                action_type="ADMIN",
                target_resource="forged-clearance",
                ip_host="10.10.0.99",
                user_agent="RogueDBA/Replica",
                request_id=forged_req_id,
                created_at=forged_ts,
                prev_hash=seq2_hash,
                signer="api",
                event_id=forged_event_id,
                app_sig=fake_sig,
            )

            su.execute("SET LOCAL session_replication_role = replica")
            forged_log_id = int(
                su.execute(
                    """
                    INSERT INTO audit_logs (
                        chain_id, tenant_id, chain_seq, action_type, target_resource,
                        ip_address, user_agent, request_id, event_id, signer, app_sig,
                        prev_hash, curr_hash, created_at
                    )
                    VALUES (%s, %s, 3, 'ADMIN', 'forged-clearance', '10.10.0.99',
                            'RogueDBA/Replica', %s, %s, 'api', %s, %s, %s, %s)
                    RETURNING log_id
                    """,
                    (
                        tid,
                        tid,
                        forged_req_id,
                        forged_event_id,
                        fake_sig,
                        seq2_hash,
                        forged_curr_hash,
                        forged_ts,
                    ),
                ).fetchone()[0]
            )
            su.execute(
                "UPDATE chain_head SET last_seq = 3, last_hash = %s WHERE chain_id = %s",
                (forged_curr_hash, tid),
            )

        # 3. Verify: Checks 1 through 7 ALL PASS CLEANLY; ONLY Check 8 (`FORGED_ROW`) catches it!
        report = verify_all_chains(full=True, anchor_file=anchor_env["anchor_file"])
        for chk in range(1, 8):
            assert report.checks_passed[chk] is True, f"Expected check #{chk} to pass cleanly"
        assert report.checks_passed[8] is False

        tv = _tenant_violations(report, tid)
        assert len(tv) == 1
        assert tv[0].check_number == 8
        assert tv[0].violation_type == "FORGED_ROW"
        assert tv[0].log_id == forged_log_id
        assert tv[0].chain_seq == 3

        with _connect(SUPERUSER) as su:
            alert = su.execute(
                "SELECT severity, evidence FROM security_alerts WHERE dedup_key = %s",
                (f"{tid}|FORGED_ROW|3",),
            ).fetchone()
        assert alert is not None
        assert alert[0] == "CRITICAL"
        assert alert[1]["violation_type"] == "FORGED_ROW"
        assert alert[1]["log_id"] == forged_log_id
    finally:
        _cleanup_chain(tid)


# === F6 prerequisite fix: replayed genuine row -> ONLY check #9
def test_replayed_genuine_row_passes_checks_1_to_8_caught_only_by_check_9(anchor_env):
    _reset_system_chain_and_mirrors()
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 2)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        # Rogue DBA copies the genuine seq=2 row (with its valid app_sig/event_id) twice to the
        # chain tail via `session_replication_role = replica`, recomputing valid hashes.
        with _connect(SUPERUSER) as su:
            src = su.execute(
                """
                SELECT tenant_id, actor_id, api_key_id, action_type, target_resource,
                       host(ip_address), user_agent, request_id, event_id, signer, app_sig, curr_hash, signed_at
                FROM audit_logs WHERE chain_id = %s AND chain_seq = 2
                """,
                (tid,),
            ).fetchone()
            (t_id, actor_id, key_id, action, target, ip_host, ua, req_id,
             event_id, signer, app_sig, last_hash, signed_at) = src
            prev_h = bytes(last_hash)
            replay_log_ids: list[int] = []
            su.execute("SET LOCAL session_replication_role = replica")
            for new_seq in (3, 4):
                ts = datetime.now(timezone.utc) + timedelta(milliseconds=new_seq)
                curr = compute_entry_hash(
                    chain_id=tid, chain_seq=new_seq, tenant_id=t_id, actor_id=actor_id,
                    api_key_id=key_id, action_type=action, target_resource=target,
                    ip_host=ip_host, user_agent=ua, request_id=req_id, created_at=ts,
                    prev_hash=prev_h, signer=signer, event_id=event_id, app_sig=bytes(app_sig),
                )
                replay_log_ids.append(
                    int(
                        su.execute(
                            """
                            INSERT INTO audit_logs (
                                chain_id, tenant_id, chain_seq, action_type, target_resource,
                                ip_address, user_agent, request_id, event_id, signer, app_sig,
                                prev_hash, curr_hash, created_at, signed_at
                            )
                            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                            RETURNING log_id
                            """,
                            (tid, t_id, new_seq, action, target, ip_host, ua, req_id,
                             event_id, signer, app_sig, prev_h, curr, ts, signed_at),
                        ).fetchone()[0]
                    )
                )
                prev_h = curr
            su.execute(
                "UPDATE chain_head SET last_seq = 4, last_hash = %s WHERE chain_id = %s",
                (prev_h, tid),
            )

        for full_flag in (True, False):
            report = verify_all_chains(full=full_flag, anchor_file=anchor_env["anchor_file"])
            for chk in range(1, 9):
                assert report.checks_passed[chk] is True, f"check #{chk} should be clean"
            assert report.checks_passed[9] is False
            tv = _tenant_violations(report, tid)
            assert {v.violation_type for v in tv} == {"REPLAYED_ROW"}
            assert sorted(v.log_id for v in tv) == sorted(replay_log_ids)
    finally:
        _cleanup_chain(tid)


# --------------------------- compose volume & signing-key isolation check
def test_compose_isolates_anchor_and_row_signing_keys_between_api_and_siem():
    compose_text = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text(
        encoding="utf-8"
    )
    # `anchors:` mount appears strictly once under `siem` (never under `db` or `api`).
    assert compose_text.count("anchors:/var/lib/zerovault/anchors") == 1
    # `api` strips `ANCHOR_SIGNING_KEY`, while `siem` receives only `AUDIT_ROW_PUBLIC_KEY` (never `AUDIT_ROW_SIGNING_KEY`).
    assert 'ANCHOR_SIGNING_KEY: ""' in compose_text
    assert "unset ANCHOR_SIGNING_KEY" in compose_text
    assert "AUDIT_ROW_PUBLIC_KEY: ${AUDIT_ROW_PUBLIC_KEY}" in compose_text
    assert "AUDIT_ROW_SIGNING_KEY" not in compose_text
