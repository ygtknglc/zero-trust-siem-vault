"""External Ed25519 hash-chain anchoring (`python -m app.siem.anchor --once`).

Periodically snapshots the latest committed `(chain_id, chain_seq, curr_hash)` of
every audit chain, signs a canonical JSON record with an out-of-DB Ed25519 private
key (`ANCHOR_SIGNING_KEY`), chains each anchor to the SHA-256 of the previous
anchor line (`prev_anchor_hash`), appends + fsyncs to `anchors.jsonl`, and writes
a convenience copy into `chain_anchors`.
"""
import argparse
import base64
import binascii
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
from uuid import UUID

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
import psycopg

from app.core.config import get_settings
from app.core.crypto import _read_dotenv_file
from app.siem.chain_hash import format_utc_timestamp

ED25519_KEY_BYTES = 32
ED25519_SIG_BYTES = 64
ANCHOR_GENESIS_PREV_HASH = hashlib.sha256(b"GENESIS|ANCHOR_LOG").hexdigest()


class AnchorKeyError(ValueError):
    """Raised when an Ed25519 signing or public key is missing or invalid."""


class AnchorFileError(RuntimeError):
    """Raised when the existing anchor JSONL file cannot be parsed safely."""


@dataclass(frozen=True)
class AnchorRecord:
    chain_id: UUID
    chain_seq: int
    curr_hash_hex: str
    anchored_at: str
    prev_anchor_hash: str
    signature_hex: str
    raw_line: str
    line_number: int


def _read_key_env(var_name: str, explicit_b64: str | None = None) -> str:
    if explicit_b64 is not None:
        val = explicit_b64.strip()
    elif var_name in os.environ:
        # Respect explicit empty override (e.g. `ANCHOR_SIGNING_KEY=""` in the API container).
        val = os.environ[var_name].strip()
    else:
        val = _read_dotenv_file(Path(".env")).get(var_name, "").strip()

    if not val:
        raise AnchorKeyError(f"{var_name} is not configured")
    return val


def _decode_32_byte_key(raw_b64: str, label: str) -> bytes:
    try:
        decoded = base64.b64decode(raw_b64, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise AnchorKeyError(f"{label} is not valid base64") from exc
    if len(decoded) != ED25519_KEY_BYTES:
        raise AnchorKeyError(
            f"{label} decoded to {len(decoded)} bytes; expected {ED25519_KEY_BYTES} bytes"
        )
    return decoded


def load_signing_key(raw_b64: str | None = None) -> Ed25519PrivateKey:
    encoded = _read_key_env("ANCHOR_SIGNING_KEY", raw_b64)
    return Ed25519PrivateKey.from_private_bytes(
        _decode_32_byte_key(encoded, "ANCHOR_SIGNING_KEY")
    )


def load_public_key(raw_b64: str | None = None) -> Ed25519PublicKey:
    encoded = _read_key_env("ANCHOR_PUBLIC_KEY", raw_b64)
    return Ed25519PublicKey.from_public_bytes(
        _decode_32_byte_key(encoded, "ANCHOR_PUBLIC_KEY")
    )


def canonical_anchor_payload_bytes(
    *,
    chain_id: UUID | str,
    chain_seq: int,
    curr_hash_hex: str,
    anchored_at: str,
    prev_anchor_hash: str,
) -> bytes:
    """Deterministic UTF-8 JSON bytes signed by Ed25519 (sorted keys, compact separators)."""
    payload = {
        "anchored_at": anchored_at,
        "chain_id": str(UUID(str(chain_id))).lower(),
        "chain_seq": int(chain_seq),
        "curr_hash_hex": curr_hash_hex.lower(),
        "prev_anchor_hash": prev_anchor_hash.lower(),
    }
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def serialize_signed_anchor_line(
    *,
    chain_id: UUID | str,
    chain_seq: int,
    curr_hash_hex: str,
    anchored_at: str,
    prev_anchor_hash: str,
    signature_hex: str,
) -> str:
    record = {
        "anchored_at": anchored_at,
        "chain_id": str(UUID(str(chain_id))).lower(),
        "chain_seq": int(chain_seq),
        "curr_hash_hex": curr_hash_hex.lower(),
        "prev_anchor_hash": prev_anchor_hash.lower(),
        "signature_hex": signature_hex.lower(),
    }
    return json.dumps(
        record,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def hash_anchor_line(raw_line: str) -> str:
    """SHA-256 hex digest of an anchor JSONL line (without trailing newline)."""
    return hashlib.sha256(raw_line.encode("utf-8")).hexdigest()


def _read_existing_tail(
    anchor_file: Path,
) -> tuple[dict[UUID, tuple[int, str]], str]:
    """Return `(latest_by_chain, last_line_sha256)` purely from the external JSONL file.

    Never reads `chain_anchors` in PostgreSQL: the external file is the sole source
    of truth so a Rogue DBA tampering with `chain_anchors` cannot trick anchoring.
    """
    latest_by_chain: dict[UUID, tuple[int, str]] = {}
    prev_hash = ANCHOR_GENESIS_PREV_HASH

    if not anchor_file.exists():
        return latest_by_chain, prev_hash

    for line_no, raw in enumerate(
        anchor_file.read_text(encoding="utf-8").splitlines(), start=1
    ):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
            cid = UUID(str(obj["chain_id"]))
            cseq = int(obj["chain_seq"])
            chex = str(obj["curr_hash_hex"]).lower()
        except (ValueError, KeyError, TypeError) as exc:
            raise AnchorFileError(
                f"Corrupted anchor JSONL at {anchor_file}:{line_no}"
            ) from exc
        latest_by_chain[cid] = (cseq, chex)
        prev_hash = hash_anchor_line(raw)

    return latest_by_chain, prev_hash


def anchor_once(
    *,
    anchor_file: Path | str | None = None,
    signing_key: Ed25519PrivateKey | None = None,
    conninfo: str | None = None,
) -> list[AnchorRecord]:
    """Snapshot all chains that advanced since their last external anchor."""
    settings = get_settings()
    target_path = Path(anchor_file) if anchor_file is not None else Path(settings.anchor_file_path)
    priv_key = signing_key if signing_key is not None else load_signing_key()
    dsn = conninfo if conninfo is not None else settings.siem_conninfo

    latest_by_chain, prev_anchor_hash = _read_existing_tail(target_path)
    target_path.parent.mkdir(parents=True, exist_ok=True)

    written: list[AnchorRecord] = []

    with psycopg.connect(dsn, autocommit=False) as conn:
        with conn.transaction():
            # NOTE on gap-free visibility:
            # `audit_logs_hash_chain_trg()` locks `chain_head` (`SELECT ... FOR UPDATE`)
            # per `chain_id` until transaction COMMIT. Therefore, commit order per chain
            # strictly equals `chain_seq` order (`seq = N + 1` cannot even be assigned
            # until `seq = N` has committed or rolled back). The highest visible row per
            # `chain_id` in `audit_logs` is thus always a contiguous prefix `1..chain_seq`.
            rows = conn.execute(
                """
                SELECT DISTINCT ON (chain_id)
                       chain_id,
                       chain_seq,
                       curr_hash
                FROM audit_logs
                ORDER BY chain_id ASC, chain_seq DESC
                """
            ).fetchall()

        if not rows:
            return written

        existing_lines = (
            sum(1 for ln in target_path.read_text(encoding="utf-8").splitlines() if ln.strip())
            if target_path.exists()
            else 0
        )

        with open(target_path, "a", encoding="utf-8") as handle:
            for chain_id_raw, chain_seq_raw, curr_hash_raw in rows:
                cid = UUID(str(chain_id_raw))
                cseq = int(chain_seq_raw)
                curr_bytes = bytes(curr_hash_raw)
                curr_hex = curr_bytes.hex()

                prior = latest_by_chain.get(cid)
                if prior is not None and cseq <= prior[0]:
                    # Never re-anchor unless the chain has strictly advanced (`cseq > prior_seq`).
                    # Re-anchoring at `cseq == prior_seq` when `curr_hex != prior_hex` would sign
                    # a Rogue DBA's recomputed chain; re-anchoring at `cseq < prior_seq` after a
                    # tail truncation would append a regressive sequence into `anchors.jsonl`.
                    continue

                now_utc = datetime.now(timezone.utc)
                anchored_at_str = format_utc_timestamp(now_utc)
                payload_bytes = canonical_anchor_payload_bytes(
                    chain_id=cid,
                    chain_seq=cseq,
                    curr_hash_hex=curr_hex,
                    anchored_at=anchored_at_str,
                    prev_anchor_hash=prev_anchor_hash,
                )
                signature = priv_key.sign(payload_bytes)
                sig_hex = signature.hex()

                raw_line = serialize_signed_anchor_line(
                    chain_id=cid,
                    chain_seq=cseq,
                    curr_hash_hex=curr_hex,
                    anchored_at=anchored_at_str,
                    prev_anchor_hash=prev_anchor_hash,
                    signature_hex=sig_hex,
                )

                # Append to the external file and fsync BEFORE mirroring to PostgreSQL.
                handle.write(raw_line + "\n")
                handle.flush()
                os.fsync(handle.fileno())

                existing_lines += 1
                prev_anchor_hash = hash_anchor_line(raw_line)
                latest_by_chain[cid] = (cseq, curr_hex)

                with conn.transaction():
                    conn.execute(
                        """
                        INSERT INTO chain_anchors (
                            chain_id, chain_seq, curr_hash, signature, anchored_at
                        )
                        VALUES (%s, %s, %s, %s, %s)
                        """,
                        (cid, cseq, curr_bytes, signature, now_utc),
                    )

                written.append(
                    AnchorRecord(
                        chain_id=cid,
                        chain_seq=cseq,
                        curr_hash_hex=curr_hex,
                        anchored_at=anchored_at_str,
                        prev_anchor_hash=json.loads(raw_line)["prev_anchor_hash"],
                        signature_hex=sig_hex,
                        raw_line=raw_line,
                        line_number=existing_lines,
                    )
                )

    return written


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Snapshot and Ed25519-sign audit hash-chain heads into anchors.jsonl.",
    )
    parser.add_argument(
        "--once",
        action="store_true",
        help="Run a single anchoring pass and exit.",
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
    records = anchor_once(anchor_file=args.anchor_file)
    print(f"Anchored {len(records)} updated chain(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
