"""9-point audit hash-chain, row-authenticity, replay, and external Ed25519 anchor verifier.

Connects as `siem_worker_role` and verifies:
  1. `chain_seq` continuity (starts at 1, no gaps or duplicates) -> deletion/insertion
  2. `prev_hash == previous curr_hash` (or genesis)              -> chain break
  3. Recomputed `curr_hash` (15 fields incl. `signer/event_id`)  -> column tampering
  4. External signed anchor `(seq, hash)` == DB row `curr_hash`  -> full chain recomputation
  5. DB max `chain_seq` >= latest external anchor `chain_seq`    -> tail truncation
  6. Ed25519 anchor signatures, `prev_anchor_hash` file chain,   -> anchor file tampering,
     DB `chain_anchors` truncation tripwire, & missing-file age     tail cut, or deletion
  7. `trg_audit_logs_hash_chain` active (`pg_trigger.tgenabled`) -> trigger disabled/dropped
  8. Per-row Ed25519 `app_sig` (`api` or `siem` public key)      -> forged rows appended via
                                                                    `session_replication_role = replica`
  9. Global `app_sig` uniqueness (deterministic Ed25519 check)   -> replayed genuine rows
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
    load_row_public_key,
    load_siem_row_public_key,
    verify_audit_row_signature,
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


def _check_anchor_file_tripwires(
    conn: psycopg.Connection,
    *,
    anchor_file: Path,
    verified_anchors: dict[UUID, list[AnchorRecord]],
    anchor_interval_seconds: float,
) -> list[ChainViolation]:
    """Check 6c/6d tripwires for tail-truncated or deleted `anchors.jsonl`."""
    violations: list[ChainViolation] = []

    mirror_heads = conn.execute(
        "SELECT chain_id, max(chain_seq) FROM chain_anchors GROUP BY chain_id"
    ).fetchall()
    for cid_raw, db_max_seq_raw in mirror_heads:
        cid = UUID(str(cid_raw))
        db_max_seq = int(db_max_seq_raw)
        chain_file_anchors = verified_anchors.get(cid, [])
        file_max_seq = chain_file_anchors[-1].chain_seq if chain_file_anchors else 0
        if db_max_seq > file_max_seq:
            violations.append(
                ChainViolation(
                    check_number=6,
                    violation_type="ANCHOR_FILE_TRUNCATED",
                    chain_id=cid,
                    log_id=None,
                    chain_seq=db_max_seq,
                    expected_hash=None,
                    found_hash=None,
                    dedup_key=f"{cid}|ANCHOR_FILE_TRUNCATED|{db_max_seq}",
                    detail=(
                        f"External anchor file truncated or reset: file max seq={file_max_seq} "
                        f"< DB chain_anchors tripwire max seq={db_max_seq}"
                    ),
                )
            )

    file_missing_or_empty = (not anchor_file.exists()) or not any(
        ln.strip() for ln in anchor_file.read_text(encoding="utf-8").splitlines()
    )
    if file_missing_or_empty:
        aged_rows = int(
            conn.execute(
                """
                SELECT count(*)
                FROM audit_logs
                WHERE created_at < now() - make_interval(secs => %s)
                """,
                (float(anchor_interval_seconds),),
            ).fetchone()[0]
        )
        if aged_rows > 0:
            violations.append(
                ChainViolation(
                    check_number=6,
                    violation_type="ANCHOR_FILE_MISSING",
                    chain_id=None,
                    log_id=None,
                    chain_seq=0,
                    expected_hash=None,
                    found_hash=None,
                    dedup_key="GLOBAL|ANCHOR_FILE_MISSING|0",
                    detail=(
                        f"Anchor file {anchor_file} is missing or empty while {aged_rows} "
                        f"audit_logs row(s) are older than {anchor_interval_seconds}s"
                    ),
                )
            )

    return violations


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
    api_row_public_key: Ed25519PublicKey,
    siem_row_public_key: Ed25519PublicKey,
    full: bool,
) -> tuple[list[ChainViolation], list[tuple[UUID, int, int, bytes]]]:
    """Run Checks 1, 2, 3, 4, 5, and 8 for one `chain_id`, returning `(violations, window_sigs)`."""
    violations: list[ChainViolation] = []
    window_sigs: list[tuple[UUID, int, int, bytes]] = []
    latest_anchor = anchors[-1] if anchors else None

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
               curr_hash,
               signer,
               event_id,
               app_sig,
               signed_at
        FROM audit_logs
        WHERE chain_id = %s
          AND chain_seq >= %s
        ORDER BY chain_seq ASC, log_id ASC
        """,
        (chain_id, start_seq),
    ).fetchall()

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
            signer,
            event_id,
            app_sig_raw,
            signed_at,
        ) = row
        seq_int = int(c_seq)
        log_id_int = int(log_id)
        prev_bytes = bytes(prev_hash_raw)
        curr_bytes = bytes(curr_hash_raw)
        app_sig_bytes = bytes(app_sig_raw) if app_sig_raw is not None else None
        rows_by_seq.setdefault(seq_int, row)

        if app_sig_bytes is not None:
            window_sigs.append((chain_id, log_id_int, seq_int, app_sig_bytes))

        # Check 1: `chain_seq` continuity without gaps or duplicates.
        if seq_int != expected_seq:
            if not gap_reported:
                violations.append(
                    ChainViolation(
                        check_number=1,
                        violation_type="SEQ_GAP",
                        chain_id=chain_id,
                        log_id=log_id_int,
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
                        log_id=log_id_int,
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
                        log_id=log_id_int,
                        chain_seq=seq_int,
                        expected_hash=prev_row_curr_hash.hex(),
                        found_hash=prev_bytes.hex(),
                        dedup_key=f"{chain_id}|PREV_HASH_MISMATCH|{seq_int}",
                        detail=f"Broken prev_hash link at chain_seq={seq_int} (log_id={log_id})",
                    )
                )

        # Check 3: Recompute `curr_hash` (15 fields including `signer`, `event_id`, `app_sig`).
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
            signer=signer,
            event_id=event_id,
            app_sig=app_sig_bytes,
        )
        if curr_bytes != recomputed:
            violations.append(
                ChainViolation(
                    check_number=3,
                    violation_type="HASH_MISMATCH",
                    chain_id=chain_id,
                    log_id=log_id_int,
                    chain_seq=seq_int,
                    expected_hash=recomputed.hex(),
                    found_hash=curr_bytes.hex(),
                    dedup_key=f"{chain_id}|HASH_MISMATCH|{seq_int}",
                    detail=f"Row content tampered at log_id={log_id} (chain_seq={seq_int})",
                )
            )

        # Check 8: Verify Ed25519 row authenticity signature (`api` or `siem` public key).
        sig_ok = verify_audit_row_signature(
            app_sig=app_sig_bytes,
            signer=signer,
            event_id=event_id,
            api_public_key=api_row_public_key,
            siem_public_key=siem_row_public_key,
            tenant_id=tenant_id,
            actor_id=actor_id,
            api_key_id=api_key_id,
            action_type=action_type,
            target_resource=target_resource,
            ip_host=ip_host,
            user_agent=user_agent,
            request_id=request_id,
            signed_at=signed_at,
            created_at=created_at,
        )
        if not sig_ok:
            violations.append(
                ChainViolation(
                    check_number=8,
                    violation_type="FORGED_ROW",
                    chain_id=chain_id,
                    log_id=log_id_int,
                    chain_seq=seq_int,
                    expected_hash=None,
                    found_hash=app_sig_bytes.hex() if app_sig_bytes is not None else None,
                    dedup_key=f"{chain_id}|FORGED_ROW|{seq_int}",
                    detail=(
                        f"Missing or invalid Ed25519 row signature, or re-dated row (signer={signer!r}), at "
                        f"log_id={log_id} (chain_seq={seq_int})"
                    ),
                )
            )

        prev_row_seq = seq_int
        prev_row_curr_hash = curr_bytes

    # Check 4: Compare verified external anchors against DB rows (`seq <= max_db_seq`).
    anchors_to_compare = anchors if full else ([latest_anchor] if latest_anchor is not None else [])
    for anchor in anchors_to_compare:
        if anchor.chain_seq > max_db_seq:
            continue
        db_row = rows_by_seq.get(anchor.chain_seq)
        if db_row is None:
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

    return violations, window_sigs


def _check_replayed_row_signatures(
    conn: psycopg.Connection,
    *,
    full: bool,
    window_sigs: Sequence[tuple[UUID, int, int, bytes]],
) -> list[ChainViolation]:
    """Check 9: Detect duplicate deterministic Ed25519 `app_sig` values (`REPLAYED_ROW`).

    - In `--full` mode: scans all non-null `app_sig` values across `audit_logs`.
    - In incremental mode: queries `audit_logs` via `audit_logs_app_sig` index for
      every `app_sig` observed in the scanned window, catching both intra-window
      duplicates and replays of arbitrarily old pre-anchor rows.
    """
    violations: list[ChainViolation] = []

    if full:
        dup_rows = conn.execute(
            """
            SELECT chain_id, log_id, chain_seq, pg_catalog.encode(app_sig, 'hex')
            FROM (
                SELECT chain_id,
                       log_id,
                       chain_seq,
                       app_sig,
                       count(*) OVER (PARTITION BY app_sig) AS sig_count,
                       row_number() OVER (
                           PARTITION BY app_sig
                           ORDER BY created_at ASC, log_id ASC
                       ) AS occurrence_num
                FROM audit_logs
                WHERE app_sig IS NOT NULL
            ) AS ranked
            WHERE sig_count > 1
              AND occurrence_num > 1
            ORDER BY chain_id ASC, chain_seq ASC, log_id ASC
            """
        ).fetchall()
        for cid_raw, log_id_raw, cseq_raw, sig_hex in dup_rows:
            cid = UUID(str(cid_raw))
            cseq = int(cseq_raw)
            lid = int(log_id_raw)
            violations.append(
                ChainViolation(
                    check_number=9,
                    violation_type="REPLAYED_ROW",
                    chain_id=cid,
                    log_id=lid,
                    chain_seq=cseq,
                    expected_hash=None,
                    found_hash=sig_hex,
                    dedup_key=f"{cid}|REPLAYED_ROW|{cseq}",
                    detail=(
                        f"Duplicate deterministic Ed25519 app_sig replayed at "
                        f"log_id={lid} (chain_seq={cseq})"
                    ),
                )
            )
        return violations

    if not window_sigs:
        return violations

    unique_sigs = list({sig for _, _, _, sig in window_sigs})
    window_log_ids = {lid for _, lid, _, _ in window_sigs}

    matched = conn.execute(
        """
        SELECT chain_id, log_id, chain_seq, app_sig
        FROM audit_logs
        WHERE app_sig = ANY(%s)
        ORDER BY created_at ASC, log_id ASC
        """,
        (unique_sigs,),
    ).fetchall()

    seen_first: set[bytes] = set()
    for cid_raw, log_id_raw, cseq_raw, sig_raw in matched:
        sig_bytes = bytes(sig_raw)
        lid = int(log_id_raw)
        if sig_bytes not in seen_first:
            seen_first.add(sig_bytes)
            continue
        if lid in window_log_ids:
            cid = UUID(str(cid_raw))
            cseq = int(cseq_raw)
            violations.append(
                ChainViolation(
                    check_number=9,
                    violation_type="REPLAYED_ROW",
                    chain_id=cid,
                    log_id=lid,
                    chain_seq=cseq,
                    expected_hash=None,
                    found_hash=sig_bytes.hex(),
                    dedup_key=f"{cid}|REPLAYED_ROW|{cseq}",
                    detail=(
                        f"Duplicate deterministic Ed25519 app_sig replayed at "
                        f"log_id={lid} (chain_seq={cseq})"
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
    row_public_key: Ed25519PublicKey | None = None,
    siem_row_public_key: Ed25519PublicKey | None = None,
    anchor_interval_seconds: float | None = None,
    conninfo: str | None = None,
    emit_alerts: bool = True,
) -> VerificationReport:
    """Run all 9 integrity, authenticity, and anti-replay checks."""
    settings = get_settings()
    target_path = Path(anchor_file) if anchor_file is not None else Path(settings.anchor_file_path)
    pub_key = public_key if public_key is not None else load_public_key()
    api_row_pub = row_public_key if row_public_key is not None else load_row_public_key()
    siem_row_pub = (
        siem_row_public_key if siem_row_public_key is not None else load_siem_row_public_key()
    )
    effective_anchor_interval = (
        float(anchor_interval_seconds)
        if anchor_interval_seconds is not None
        else float(settings.anchor_interval_seconds)
    )
    dsn = conninfo if conninfo is not None else settings.siem_conninfo

    all_violations: list[ChainViolation] = []
    scanned_window_sigs: list[tuple[UUID, int, int, bytes]] = []

    # Check 6a/6b: Verify external anchor file first; never trust unverified checkpoints.
    verified_anchors, file_violations = verify_anchor_file(target_path, pub_key)
    all_violations.extend(file_violations)

    with psycopg.connect(dsn, autocommit=False) as conn:
        # Check 6c/6d: Tail-truncation (`chain_anchors` tripwire) & missing-file age check.
        tripwire_violations = _check_anchor_file_tripwires(
            conn,
            anchor_file=target_path,
            verified_anchors=verified_anchors,
            anchor_interval_seconds=effective_anchor_interval,
        )
        all_violations.extend(tripwire_violations)

        effective_full = full or bool(file_violations) or bool(tripwire_violations)

        # Check 7: Verify hash-chain trigger is active on `audit_logs` and all partitions.
        all_violations.extend(_check_hash_chain_triggers_enabled(conn))

        db_chains = {
            UUID(str(row[0]))
            for row in conn.execute("SELECT DISTINCT chain_id FROM audit_logs").fetchall()
        }
        all_chain_ids = sorted(db_chains | set(verified_anchors.keys()), key=str)

        for cid in all_chain_ids:
            chain_violations, chain_sigs = _verify_single_chain(
                conn,
                chain_id=cid,
                anchors=verified_anchors.get(cid, []),
                api_row_public_key=api_row_pub,
                siem_row_public_key=siem_row_pub,
                full=effective_full,
            )
            all_violations.extend(chain_violations)
            scanned_window_sigs.extend(chain_sigs)

        # Check 9: Detect replayed deterministic Ed25519 `app_sig` rows (`REPLAYED_ROW`).
        all_violations.extend(
            _check_replayed_row_signatures(
                conn,
                full=effective_full,
                window_sigs=scanned_window_sigs,
            )
        )

        alerts_inserted = _persist_violations(conn, all_violations) if emit_alerts else 0

    failed_checks = {v.check_number for v in all_violations}
    checks_passed = {num: (num not in failed_checks) for num in range(1, 10)}

    return VerificationReport(
        violations=tuple(all_violations),
        checks_passed=checks_passed,
        alerts_inserted=alerts_inserted,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Verify audit hash chains, row signatures, replays, and external Ed25519 anchors.",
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
