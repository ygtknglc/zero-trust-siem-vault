"""F5 external Ed25519 anchoring, 7-point chain verifier, and Rogue DBA tests."""
import base64
import json
from pathlib import Path
import uuid

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import pytest

from app.siem.anchor import anchor_once, load_public_key, load_signing_key
from app.siem.anchor import main as anchor_cli_main
from app.siem.chain_hash import compute_entry_hash, compute_genesis_hash, format_ip_host
from app.siem.verifier import main as verifier_cli_main
from app.siem.verifier import verify_all_chains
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
    """Isolated Ed25519 key pair and temporary `anchors.jsonl` path per test."""
    sk_b64, pk_b64 = _make_ed25519_pair()
    anchor_path = tmp_path / "anchors" / "anchors.jsonl"
    monkeypatch.setenv("ANCHOR_SIGNING_KEY", sk_b64)
    monkeypatch.setenv("ANCHOR_PUBLIC_KEY", pk_b64)
    monkeypatch.setenv("ANCHOR_FILE_PATH", str(anchor_path))
    return {
        "anchor_file": anchor_path,
        "sk_b64": sk_b64,
        "pk_b64": pk_b64,
        "signing_key": load_signing_key(sk_b64),
        "public_key": load_public_key(pk_b64),
    }


def _seed_tenant_audit_rows(
    tenant_id: uuid.UUID,
    count: int,
    *,
    ip_address: str = "10.10.0.1",
) -> list[int]:
    """Insert `count` committed audit rows for `tenant_id` as `vault_app_role`."""
    log_ids: list[int] = []
    with _connect("vault_app_role") as app_conn:
        for idx in range(count):
            with app_conn.transaction():
                app_conn.execute(
                    "SELECT set_config('app.current_tenant_id', %s, true)",
                    (str(tenant_id),),
                )
                app_conn.execute(
                    """
                    INSERT INTO audit_logs (
                        tenant_id, action_type, target_resource, ip_address, user_agent, request_id
                    )
                    VALUES (%s, 'READ', %s, %s, %s, %s)
                    """,
                    (
                        tenant_id,
                        f"secret-{idx + 1}",
                        ip_address,
                        f"AnchorTest/{idx + 1}",
                        uuid.uuid4(),
                    ),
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


def _tenant_violations(report, tenant_id: uuid.UUID):
    return [v for v in report.violations if v.chain_id == tenant_id]


# ------------------------------------------- baseline &unchanged-chain skip
def test_clean_chain_and_anchor_produce_zero_alerts_and_skip_unchanged(anchor_env):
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
    tid = uuid.uuid4()
    try:
        # 1. Create seq 1..3 and anchor at seq = 3.
        _seed_tenant_audit_rows(tid, 3)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        # 2. Append seq = 4 so after deleting 1 row and renumbering, max_seq stays 3 (== anchor seq 3).
        _seed_tenant_audit_rows(tid, 1)

        # 3. Rogue DBA deletes seq = 2, renumbers seq 3->2 and 4->3, and recomputes every hash!
        with _connect(SUPERUSER) as su:
            su.execute("DELETE FROM audit_logs WHERE chain_id = %s AND chain_seq = 2", (tid,))
            remaining = su.execute(
                """
                SELECT log_id, created_at, tenant_id, actor_id, api_key_id,
                       action_type, target_resource, pg_catalog.host(ip_address),
                       user_agent, request_id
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
                ) = row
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

        # Verify in `--full` mode: Checks 1, 2, 3 (and 5, 6, 7) ALL PASS; ONLY Check 4 catches it!
        full_report = verify_all_chains(full=True, anchor_file=anchor_env["anchor_file"])
        assert full_report.checks_passed[1] is True
        assert full_report.checks_passed[2] is True
        assert full_report.checks_passed[3] is True
        assert full_report.checks_passed[5] is True
        assert full_report.checks_passed[6] is True
        assert full_report.checks_passed[7] is True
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
        mod_lines = [*original_lines[:-1], json.dumps(tampered_obj, sort_keys=True, separators=(",", ":"))]
        modified_file.write_text("\n".join(mod_lines) + "\n", encoding="utf-8")

        rep_mod = verify_all_chains(full=False, anchor_file=modified_file, emit_alerts=False)
        assert rep_mod.checks_passed[6] is False
        assert any(v.violation_type == "ANCHOR_FILE_TAMPER" for v in rep_mod.violations)

        # Case e2: Delete the first line (all remaining lines keep valid Ed25519 signatures,
        # caught via broken `prev_anchor_hash` linkage!).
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
    # Confirm why the verbatim `host(ip_address)` path matters: Python normalizes differently.
    assert format_ip_host("::1.2.3.4") == "::102:304"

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
    tid = uuid.uuid4()
    try:
        _seed_tenant_audit_rows(tid, 3)
        anchor_once(anchor_file=anchor_env["anchor_file"])

        # 1. Corrupt `chain_anchors` in DB while keeping `audit_logs` & `anchors.jsonl` clean -> 0 alerts.
        with _connect(SUPERUSER) as su:
            su.execute(
                "UPDATE chain_anchors SET curr_hash = '\\xdeadbeef', chain_seq = 999 "
                "WHERE chain_id = %s",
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


# --------------------------- compose volume & signing-key isolation check
def test_compose_isolates_anchor_signing_key_and_volume_to_siem_service():
    compose_text = (Path(__file__).resolve().parents[1] / "docker-compose.yml").read_text(
        encoding="utf-8"
    )
    # `anchors:` mount appears strictly once under `siem` (never under `db` or `api`).
    assert compose_text.count("anchors:/var/lib/zerovault/anchors") == 1
    assert 'ANCHOR_SIGNING_KEY: ""' in compose_text
    assert "unset ANCHOR_SIGNING_KEY" in compose_text
