"""7-point audit hash-chain and external Ed25519 anchor verifier.

Connects as `siem_worker_role` and verifies:
  1. `chain_seq` continuity (starts at 1, no gaps or duplicates) -> deletion/insertion
  2. `prev_hash == previous curr_hash` (or genesis)              -> chain break
  3. Recomputed `curr_hash` (using verbatim PG `host(ip)`)       -> column tampering
  4. External signed anchor `(seq, hash)` == DB row `curr_hash`  -> full chain recomputation
  5. DB max `chain_seq` >= latest external anchor `chain_seq`    -> tail truncation
  6. Ed25519 anchor signatures & `prev_anchor_hash` file chain   -> anchor file tampering
  7. `trg_audit_logs_hash_chain` active (`pg_trigger.tgenabled`) -> trigger disabled/dropped

Incremental mode (default) starts from the latest VERIFIED external anchor per
chain rather than any in-DB checkpoint (so a Rogue DBA cannot advance a DB
checkpoint to skip tampered rows). `--full` verifies from genesis (`seq = 1`).
"""
import argparse
from collections.abc import Sequence
from dataclasses import dataclass
import json
from pathlib import Path
import sys
from uuid import UUID

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import psycopg

from app.core.config import get_settings
from app.siem.anchor import (
    ANCHOR_GENESIS_PREV_HASH,
    AnchorRecord,
    canonical_anchor_payload_bytes,
    hash_anchor_line,
    load_public_key,
)
from app.siem.chain_hash import (
    SYSTEM_CHAIN_ID,
    compute_entry_hash,
    compute_genesis_hash,
)

RULE_CHAIN_INTEGRITY = "CHAIN_INTEGRITY"


@dataclass(frozen=True)
class ChainViolation:
    check_number: int
    violation_type: str
    chain_id: UUID | None
    log_id: int | None
    chain_seq: int | None
    expected_hash: str | None
    found_hash: str | None
    dedup_key: str
    detail: str


@dataclass(frozen=True)
class VerificationReport:
    violations: tuple[ChainViolation, ...]
    checks_passed: dict[int, bool]
    alerts_inserted: int

    @property
    def ok(self) -> bool:
        return len(self.violations) == 0


def verify_anchor_file(
    anchor_file: Path,
    public_key: Ed25519PublicKey,
) -> tuple[dict[UUID, list[AnchorRecord]], list[ChainViolation]]:
    """Verify Ed25519 signatures and `prev_anchor_hash` linkage across `anchors.jsonl` (Check 6)."""
    verified_by_chain: dict[UUID, list[AnchorRecord]] = {}
    violations: list[ChainViolation] = []

    if not anchor_file.exists():
        return verified_by_chain, violations

    expected_prev_hash = ANCHOR_GENESIS_PREV_HASH
    chain_broken = False

    for line_no, raw_line in enumerate(
        anchor_file.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not raw_line.strip():
            continue

        parsed_cid: UUID | None = None
        try:
            obj = json.loads(raw_line)
            if not isinstance(obj, dict):
                raise ValueError("anchor line is not a JSON object")
            parsed_cid = UUID(str(obj["chain_id"]))
            cseq = int(obj["chain_seq"])
            curr_hex = str(obj["curr_hash_hex"]).lower()
            anchored_at = str(obj["anchored_at"])
            prev_anchor_hash = str(obj["prev_anchor_hash"]).lower()
            sig_hex = str(obj["signature_hex"]).lower()
            sig_bytes = bytes.fromhex(sig_hex)
            if cseq < 1 or len(curr_hex) != 64:
                raise ValueError("invalid chain_seq or curr_hash_hex")
        except (ValueError, KeyError, TypeError) as exc:
            chain_label = str(parsed_cid) if parsed_cid is not None else "GLOBAL"
            violations.append(
                ChainViolation(
                    check_number=6,
                    violation_type="ANCHOR_FILE_TAMPER",
                    chain_id=parsed_cid,
                    log_id=None,
                    chain_seq=line_no,
                    expected_hash=expected_prev_hash,
                    found_hash=None,
                    dedup_key=f"{chain_label}|ANCHOR_FILE_TAMPER|{line_no}",
                    detail=f"Malformed anchor record at line {line_no}: {exc}",
                )
            )
            chain_broken = True
            expected_prev_hash = hash_anchor_line(raw_line)
            continue

        # Check 6a: Verify Ed25519 signature over canonical JSON payload.
        payload_bytes = canonical_anchor_payload_bytes(
            chain_id=parsed_cid,
            chain_seq=cseq,
            curr_hash_hex=curr_hex,
            anchored_at=anchored_at,
            prev_anchor_hash=prev_anchor_hash,
        )
        sig_valid = True
        try:
            public_key.verify(sig_bytes, payload_bytes)
        except InvalidSignature:
            sig_valid = False
            violations.append(
                ChainViolation(
                    check_number=6,
                    violation_type="ANCHOR_FILE_TAMPER",
                    chain_id=parsed_cid,
                    log_id=None,
                    chain_seq=cseq,
                    expected_hash=None,
                    found_hash=sig_hex,
                    dedup_key=f"{parsed_cid}|ANCHOR_FILE_TAMPER|sig-{line_no}",
                    detail=f"Invalid Ed25519 signature on anchor line {line_no} (seq={cseq})",
                )
            )
            chain_broken = True

        # Check 6b: Verify anchor-to-anchor hash chain (`prev_anchor_hash`).
        link_valid = prev_anchor_hash == expected_prev_hash
        if not link_valid:
            violations.append(
                ChainViolation(
                    check_number=6,
                    violation_type="ANCHOR_FILE_TAMPER",
                    chain_id=parsed_cid,
                    log_id=None,
                    chain_seq=cseq,
                    expected_hash=expected_prev_hash,
                    found_hash=prev_anchor_hash,
                    dedup_key=f"{parsed_cid}|ANCHOR_FILE_TAMPER|link-{line_no}",
                    detail=(
                        f"Broken prev_anchor_hash chain at anchor line {line_no} "
                        f"(anchor deletion or reordering)"
                    ),
                )
            )
            chain_broken = True

        # Per-chain monotonic sequence check inside the anchor file.
        prior_list = verified_by_chain.get(parsed_cid, [])
        monotonic_ok = not prior_list or cseq >= prior_list[-1].chain_seq
        if not monotonic_ok:
            violations.append(
                ChainViolation(
                    check_number=6,
                    violation_type="ANCHOR_FILE_TAMPER",
                    chain_id=parsed_cid,
                    log_id=None,
                    chain_seq=cseq,
                    expected_hash=None,
                    found_hash=curr_hex,
                    dedup_key=f"{parsed_cid}|ANCHOR_FILE_TAMPER|order-{line_no}",
                    detail=f"Regressive anchor sequence {cseq} at line {line_no}",
                )
            )
            chain_broken = True

        expected_prev_hash = hash_anchor_line(raw_line)

        if sig_valid and link_valid and monotonic_ok and not chain_broken:
            verified_by_chain.setdefault(parsed_cid, []).append(
                AnchorRecord(
                    chain_id=parsed_cid,
                    chain_seq=cseq,
                    curr_hash_hex=curr_hex,
                    anchored_at=anchored_at,
                    prev_anchor_hash=prev_anchor_hash,
                    signature_hex=sig_hex,
                    raw_line=raw_line,
                    line_number=line_no,
                )
            )

    return verified_by_chain, violations


def _check_hash_chain_triggers_enabled(conn: psycopg.Connection) -> list[ChainViolation]:
    """Verify `trg_audit_logs_hash_chain` exists and is enabled on `audit_logs` and all partitions (Check 7)."""
    violations: list[ChainViolation] = []

    parent_row = conn.execute(
        """
        SELECT t.tgenabled::text
        FROM pg_catalog.pg_trigger AS t
        WHERE t.tgrelid = 'public.audit_logs'::regclass
          AND t.tgname = 'trg_audit_logs_hash_chain'
          AND NOT t.tgisinternal
        """
    ).fetchone()

    if parent_row is None:
        violations.append(
            ChainViolation(
                check_number=7,
                violation_type="TRIGGER_DISABLED",
                chain_id=None,
                log_id=None,
                chain_seq=0,
                expected_hash="ENABLED",
                found_hash="MISSING",
                dedup_key="GLOBAL|TRIGGER_DISABLED|audit_logs",
                detail="Trigger trg_audit_logs_hash_chain is missing on public.audit_logs",
            )
        )
        return violations

    disabled_targets = conn.execute(
        """
        SELECT c.relname, t.tgenabled::text
        FROM pg_catalog.pg_trigger AS t
        JOIN pg_catalog.pg_class   AS c ON c.oid = t.tgrelid
        WHERE t.tgname = 'trg_audit_logs_hash_chain'
          AND (
              t.tgrelid = 'public.audit_logs'::regclass
              OR t.tgrelid IN (
                  SELECT i.inhrelid
                  FROM pg_catalog.pg_inherits AS i
                  WHERE i.inhparent = 'public.audit_logs'::regclass
              )
          )
          AND t.tgenabled NOT IN ('O', 'A')
        ORDER BY c.relname
        """
    ).fetchall()

    for relname, tgenabled in disabled_targets:
        violations.append(
            ChainViolation(
                check_number=7,
                violation_type="TRIGGER_DISABLED",
                chain_id=None,
                log_id=None,
                chain_seq=0,
                expected_hash="O",
                found_hash=tgenabled,
                dedup_key=f"GLOBAL|TRIGGER_DISABLED|{relname}",
                detail=f"Trigger trg_audit_logs_hash_chain is disabled (tgenabled={tgenabled!r}) on {relname}",
            )
        )

    return violations


def _verify_single_chain(
    conn: psycopg.Connection,
    *,
    chain_id: UUID,
    anchors: list[AnchorRecord],
    full: bool,
) -> list[ChainViolation]:
    """Run Checks 1, 2, 3, 4, and 5 against `audit_logs` for one `chain_id`."""
    violations: list[ChainViolation] = []
    latest_anchor = anchors[-1] if anchors else None

    # Incremental mode starts at the latest VERIFIED external anchor; `--full` starts at seq = 1.
    start_seq = 1 if (full or latest_anchor is None) else latest_anchor.chain_seq

    rows = conn.execute(
        """
        SELECT log_id,
               chain_id,
               chain_seq,
               tenant_id,
               actor_id,
               api_key_id,
               action_type,
               target_resource,
               pg_catalog.host(ip_address) AS ip_host,
               user_agent,
               request_id,
               created_at,
               prev_hash,
               curr_hash
        FROM audit_logs
        WHERE chain_id = %s
          AND chain_seq >= %s
        ORDER BY chain_seq ASC, log_id ASC
        """,
        (chain_id, start_seq),
    ).fetchall()

    # Determine actual max sequence in DB when rows from `start_seq` are empty.
    if rows:
        max_db_seq = int(rows[-1][2])
    else:
        max_row = conn.execute(
            "SELECT coalesce(max(chain_seq), 0) FROM audit_logs WHERE chain_id = %s",
            (chain_id,),
        ).fetchone()
        max_db_seq = int(max_row[0])

    # Check 5: Tail truncation (`max_db_seq < latest_anchor.chain_seq`).
    if latest_anchor is not None and max_db_seq < latest_anchor.chain_seq:
        violations.append(
            ChainViolation(
                check_number=5,
                violation_type="TRUNCATION",
                chain_id=chain_id,
                log_id=None,
                chain_seq=latest_anchor.chain_seq,
                expected_hash=latest_anchor.curr_hash_hex,
                found_hash=None,
                dedup_key=f"{chain_id}|TRUNCATION|{latest_anchor.chain_seq}",
                detail=(
                    f"Chain truncated: DB max chain_seq={max_db_seq} < "
                    f"anchored chain_seq={latest_anchor.chain_seq}"
                ),
            )
        )

    rows_by_seq: dict[int, tuple] = {}
    expected_seq = start_seq
    prev_row_seq: int | None = None
    prev_row_curr_hash: bytes | None = None
    gap_reported = False

    for row in rows:
        (
            log_id,
            c_id,
            c_seq,
            tenant_id,
            actor_id,
            api_key_id,
            action_type,
            target_resource,
            ip_host,
            user_agent,
            request_id,
            created_at,
            prev_hash_raw,
            curr_hash_raw,
        ) = row
        seq_int = int(c_seq)
        prev_bytes = bytes(prev_hash_raw)
        curr_bytes = bytes(curr_hash_raw)
        rows_by_seq.setdefault(seq_int, row)

        # Check 1: `chain_seq` continuity without gaps or duplicates.
        if seq_int != expected_seq:
            if not gap_reported:
                violations.append(
                    ChainViolation(
                        check_number=1,
                        violation_type="SEQ_GAP",
                        chain_id=chain_id,
                        log_id=int(log_id),
                        chain_seq=expected_seq,
                        expected_hash=None,
                        found_hash=None,
                        dedup_key=f"{chain_id}|SEQ_GAP|{expected_seq}",
                        detail=f"Expected chain_seq={expected_seq}, found chain_seq={seq_int}",
                    )
                )
                gap_reported = True
            expected_seq = seq_int + 1
        else:
            expected_seq += 1

        # Check 2: `prev_hash` linkage (genesis at seq 1, prior row's curr_hash when contiguous).
        if seq_int == 1 and prev_row_seq is None:
            genesis = compute_genesis_hash(chain_id)
            if prev_bytes != genesis:
                violations.append(
                    ChainViolation(
                        check_number=2,
                        violation_type="PREV_HASH_MISMATCH",
                        chain_id=chain_id,
                        log_id=int(log_id),
                        chain_seq=1,
                        expected_hash=genesis.hex(),
                        found_hash=prev_bytes.hex(),
                        dedup_key=f"{chain_id}|PREV_HASH_MISMATCH|1",
                        detail="Genesis prev_hash mismatch at chain_seq=1",
                    )
                )
        elif prev_row_seq is not None and seq_int == prev_row_seq + 1 and prev_row_curr_hash is not None:
            if prev_bytes != prev_row_curr_hash:
                violations.append(
                    ChainViolation(
                        check_number=2,
                        violation_type="PREV_HASH_MISMATCH",
                        chain_id=chain_id,
                        log_id=int(log_id),
                        chain_seq=seq_int,
                        expected_hash=prev_row_curr_hash.hex(),
                        found_hash=prev_bytes.hex(),
                        dedup_key=f"{chain_id}|PREV_HASH_MISMATCH|{seq_int}",
                        detail=f"Broken prev_hash link at chain_seq={seq_int} (log_id={log_id})",
                    )
                )

        # Check 3: Recompute `curr_hash` using verbatim PostgreSQL `host(ip_address)`.
        recomputed = compute_entry_hash(
            chain_id=c_id,
            chain_seq=seq_int,
            tenant_id=tenant_id,
            actor_id=actor_id,
            api_key_id=api_key_id,
            action_type=action_type,
            target_resource=target_resource,
            ip_host=ip_host,
            user_agent=user_agent,
            request_id=request_id,
            created_at=created_at,
            prev_hash=prev_bytes,
        )
        if curr_bytes != recomputed:
            violations.append(
                ChainViolation(
                    check_number=3,
                    violation_type="HASH_MISMATCH",
                    chain_id=chain_id,
                    log_id=int(log_id),
                    chain_seq=seq_int,
                    expected_hash=recomputed.hex(),
                    found_hash=curr_bytes.hex(),
                    dedup_key=f"{chain_id}|HASH_MISMATCH|{seq_int}",
                    detail=f"Row content tampered at log_id={log_id} (chain_seq={seq_int})",
                )
            )

        prev_row_seq = seq_int
        prev_row_curr_hash = curr_bytes

    # Check 4: Compare verified external anchors against DB rows (`seq <= max_db_seq`).
    anchors_to_compare = anchors if full else ([latest_anchor] if latest_anchor is not None else [])
    for anchor in anchors_to_compare:
        if anchor.chain_seq > max_db_seq:
            # Already covered by Check 5 (`TRUNCATION`).
            continue
        db_row = rows_by_seq.get(anchor.chain_seq)
        if db_row is None:
            # Row at anchored sequence was deleted while higher seq rows still exist.
            continue
        db_log_id = int(db_row[0])
        db_curr_hex = bytes(db_row[13]).hex()
        if db_curr_hex != anchor.curr_hash_hex:
            violations.append(
                ChainViolation(
                    check_number=4,
                    violation_type="ANCHOR_MISMATCH",
                    chain_id=chain_id,
                    log_id=db_log_id,
                    chain_seq=anchor.chain_seq,
                    expected_hash=anchor.curr_hash_hex,
                    found_hash=db_curr_hex,
                    dedup_key=f"{chain_id}|ANCHOR_MISMATCH|{anchor.chain_seq}",
                    detail=(
                        f"DB hash at chain_seq={anchor.chain_seq} diverges from signed external "
                        f"anchor (chain recomputation attack)"
                    ),
                )
            )

    return violations


def _persist_violations(
    conn: psycopg.Connection,
    violations: Sequence[ChainViolation],
) -> int:
    inserted = 0
    if not violations:
        return inserted

    with conn.transaction():
        for v in violations:
            tenant_id = (
                None
                if (v.chain_id is None or v.chain_id == SYSTEM_CHAIN_ID)
                else v.chain_id
            )
            evidence = json.dumps(
                {
                    "chain_id": str(v.chain_id) if v.chain_id is not None else None,
                    "check_number": v.check_number,
                    "violation_type": v.violation_type,
                    "log_id": v.log_id,
                    "chain_seq": v.chain_seq,
                    "expected_hash": v.expected_hash,
                    "found_hash": v.found_hash,
                    "detail": v.detail,
                },
                sort_keys=True,
            )
            cur = conn.execute(
                """
                INSERT INTO security_alerts (
                    rule_id, tenant_id, severity, evidence, action_taken, dedup_key
                )
                VALUES (%s, %s, 'CRITICAL', %s::jsonb, 'NONE', %s)
                ON CONFLICT (dedup_key) DO NOTHING
                """,
                (RULE_CHAIN_INTEGRITY, tenant_id, evidence, v.dedup_key),
            )
            inserted += cur.rowcount

    return inserted


def verify_all_chains(
    *,
    full: bool = False,
    anchor_file: Path | str | None = None,
    public_key: Ed25519PublicKey | None = None,
    conninfo: str | None = None,
    emit_alerts: bool = True,
) -> VerificationReport:
    """Run all 7 integrity checks across `anchors.jsonl` and `audit_logs`."""
    settings = get_settings()
    target_path = Path(anchor_file) if anchor_file is not None else Path(settings.anchor_file_path)
    pub_key = public_key if public_key is not None else load_public_key()
    dsn = conninfo if conninfo is not None else settings.siem_conninfo

    all_violations: list[ChainViolation] = []

    # Check 6: Verify external anchor file first; never trust unverified checkpoints.
    verified_anchors, file_violations = verify_anchor_file(target_path, pub_key)
    all_violations.extend(file_violations)
    effective_full = full or bool(file_violations)

    with psycopg.connect(dsn, autocommit=False) as conn:
        # Check 7: Verify hash-chain trigger is active on `audit_logs` and all partitions.
        all_violations.extend(_check_hash_chain_triggers_enabled(conn))

        db_chains = {
            UUID(str(row[0]))
            for row in conn.execute("SELECT DISTINCT chain_id FROM audit_logs").fetchall()
        }
        all_chain_ids = sorted(db_chains | set(verified_anchors.keys()), key=str)

        for cid in all_chain_ids:
            chain_violations = _verify_single_chain(
                conn,
                chain_id=cid,
                anchors=verified_anchors.get(cid, []),
                full=effective_full,
            )
            all_violations.extend(chain_violations)

        alerts_inserted = _persist_violations(conn, all_violations) if emit_alerts else 0

    failed_checks = {v.check_number for v in all_violations}
    checks_passed = {num: (num not in failed_checks) for num in range(1, 8)}

    return VerificationReport(
        violations=tuple(all_violations),
        checks_passed=checks_passed,
        alerts_inserted=alerts_inserted,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify audit hash chains against external Ed25519 anchors.",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="Verify every chain from genesis (seq=1) instead of latest verified anchor.",
    )
    parser.add_argument(
        "--anchor-file",
        dest="anchor_file",
        default=None,
        help="Override path to anchors.jsonl.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    report = verify_all_chains(full=args.full, anchor_file=args.anchor_file)
    if report.ok:
        mode = "full" if args.full else "incremental"
        print(f"Chain verification ({mode}) PASSED: 0 violations.")
        return 0

    for v in report.violations:
        print(
            f"CRITICAL [check #{v.check_number} {v.violation_type}] "
            f"chain={v.chain_id} seq={v.chain_seq} log_id={v.log_id}: {v.detail}",
            file=sys.stderr,
        )
    print(
        f"Chain verification FAILED: {len(report.violations)} violation(s), "
        f"{report.alerts_inserted} new alert(s) recorded.",
        file=sys.stderr,
    )
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
