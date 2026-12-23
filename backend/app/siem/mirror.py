"""Write-once copy of `anchors.jsonl` in S3 Object Lock storage (optional).

Whoever controls both `db` and `siem` can rewrite the database and re-sign the local anchor file.
Lines copied under an Object Lock in COMPLIANCE mode cannot be deleted or replaced before their
retention ends, not even by the account owner, so the rewrite no longer matches.

Set `ANCHOR_S3_BUCKET` (a bucket created with Object Lock), and optionally `ANCHOR_S3_ENDPOINT`
and `ANCHOR_S3_RETAIN_DAYS`; credentials are the usual AWS ones. `python -m app.siem.mirror`
compares the file with the copy and exits 1 if they disagree.
"""
import hashlib
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from app.core.config import get_settings

PREFIX = "anchors/"


def _key(line_number: int) -> str:
    return f"{PREFIX}{line_number:012d}.json"


def _lines(anchor_file: Path) -> list[str]:
    if not anchor_file.exists():
        return []
    return [line for line in anchor_file.read_text(encoding="utf-8").splitlines() if line.strip()]


def _first_versions(client: Any, bucket: str) -> dict[str, tuple[str, str]]:
    """Key to the id and ETag of its oldest version: a later upload must not stand in for the original."""
    oldest: dict[str, tuple[datetime, int, str, str]] = {}
    seen = 0
    for page in client.get_paginator("list_object_versions").paginate(Bucket=bucket, Prefix=PREFIX):
        for version in page.get("Versions", []):
            seen += 1
            # S3 lists a key's versions newest first, which settles equal timestamps.
            rank = (version["LastModified"], -seen, version["VersionId"], version["ETag"].strip('"'))
            if version["Key"] not in oldest or rank < oldest[version["Key"]]:
                oldest[version["Key"]] = rank
    return {key: (rank[2], rank[3]) for key, rank in oldest.items()}


def sync(anchor_file: Path, client: Any, bucket: str, retain_days: int) -> int:
    """Copy the lines that have no copy yet. Returns how many were written."""
    present = _first_versions(client, bucket)
    until = datetime.now(timezone.utc) + timedelta(days=retain_days)
    written = 0
    for number, line in enumerate(_lines(anchor_file), start=1):
        if _key(number) in present:
            continue
        client.put_object(
            Bucket=bucket, Key=_key(number), Body=line.encode("utf-8"),
            ObjectLockMode="COMPLIANCE", ObjectLockRetainUntilDate=until,
        )
        written += 1
    return written


def check(anchor_file: Path, client: Any, bucket: str) -> list[str]:
    """Differences between the file and the locked copy; empty when they agree."""
    lines = _lines(anchor_file)
    problems = []
    for key, (version, etag) in sorted(_first_versions(client, bucket).items()):
        number = int(key.removeprefix(PREFIX).removesuffix(".json"))
        if number > len(lines):
            problems.append(f"line {number} is in the locked copy but missing from the file")
            continue
        # The listing's ETag is the body's MD5, so an unchanged line needs no download. Buckets with
        # KMS encryption use another ETag; those lines are fetched and compared.
        if etag == hashlib.md5(lines[number - 1].encode("utf-8"), usedforsecurity=False).hexdigest():
            continue
        copy = client.get_object(Bucket=bucket, Key=key, VersionId=version)["Body"].read().decode("utf-8")
        if copy != lines[number - 1]:
            problems.append(f"line {number} differs from the locked copy")
    return problems


def configured() -> tuple[Any, str, int] | None:
    """(client, bucket, retain_days) from the environment, or None when mirroring is off."""
    bucket = os.environ.get("ANCHOR_S3_BUCKET", "").strip()
    if not bucket:
        return None
    import boto3

    client = boto3.client("s3", endpoint_url=os.environ.get("ANCHOR_S3_ENDPOINT") or None)
    return client, bucket, int(os.environ.get("ANCHOR_S3_RETAIN_DAYS") or 365)


def main() -> int:
    target = configured()
    if target is None:
        print("ANCHOR_S3_BUCKET is not set; there is no copy to compare with.")
        return 2
    problems = check(Path(get_settings().anchor_file_path), target[0], target[1])
    for problem in problems:
        print(problem)
    print("The anchor file matches the locked copy." if not problems else f"{len(problems)} difference(s).")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
