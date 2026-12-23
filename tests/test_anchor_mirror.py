"""The write-once copy of the anchor log: what a joint db + siem compromise cannot rewrite."""
import boto3
import pytest
from botocore.exceptions import ClientError
from moto import mock_aws

from app.siem import mirror

BUCKET = "anchor-mirror"


@pytest.fixture
def s3():
    with mock_aws():
        client = boto3.client("s3", region_name="us-east-1")
        client.create_bucket(Bucket=BUCKET, ObjectLockEnabledForBucket=True)
        yield client


def write(path, *lines):
    path.write_text("".join(f"{line}\n" for line in lines), encoding="utf-8")
    return path


def test_new_lines_are_copied_once_and_locked(s3, tmp_path):
    log = write(tmp_path / "anchors.jsonl", "one", "two")
    assert mirror.sync(log, s3, BUCKET, retain_days=30) == 2
    assert mirror.sync(log, s3, BUCKET, retain_days=30) == 0
    write(log, "one", "two", "three")
    assert mirror.sync(log, s3, BUCKET, retain_days=30) == 1
    version = s3.list_object_versions(Bucket=BUCKET)["Versions"][0]
    stored = s3.head_object(Bucket=BUCKET, Key=version["Key"], VersionId=version["VersionId"])
    assert stored["ObjectLockMode"] == "COMPLIANCE"
    with pytest.raises(ClientError):  # not even the account owner can remove it before the date
        s3.delete_object(Bucket=BUCKET, Key=version["Key"], VersionId=version["VersionId"])
    assert mirror.check(log, s3, BUCKET) == []


def test_a_rewritten_line_is_reported_and_never_copied_over(s3, tmp_path):
    log = write(tmp_path / "anchors.jsonl", "one", "two")
    mirror.sync(log, s3, BUCKET, retain_days=30)
    write(log, "one", "forged")
    assert mirror.sync(log, s3, BUCKET, retain_days=30) == 0
    assert mirror.check(log, s3, BUCKET) == ["line 2 differs from the locked copy"]


def test_a_shortened_or_deleted_log_is_reported(s3, tmp_path):
    log = write(tmp_path / "anchors.jsonl", "one", "two", "three")
    mirror.sync(log, s3, BUCKET, retain_days=30)
    write(log, "one")
    assert mirror.check(log, s3, BUCKET) == [
        "line 2 is in the locked copy but missing from the file",
        "line 3 is in the locked copy but missing from the file",
    ]
    log.unlink()
    assert len(mirror.check(log, s3, BUCKET)) == 3


def test_overwriting_the_copy_does_not_hide_the_first_version(s3, tmp_path):
    log = write(tmp_path / "anchors.jsonl", "one")
    mirror.sync(log, s3, BUCKET, retain_days=30)
    key = s3.list_object_versions(Bucket=BUCKET)["Versions"][0]["Key"]
    s3.put_object(Bucket=BUCKET, Key=key, Body=b"forged")
    write(log, "forged")
    assert mirror.check(log, s3, BUCKET) == ["line 1 differs from the locked copy"]


def test_lines_not_yet_copied_are_not_an_alarm(s3, tmp_path):
    log = write(tmp_path / "anchors.jsonl", "one")
    mirror.sync(log, s3, BUCKET, retain_days=30)
    write(log, "one", "two")
    assert mirror.check(log, s3, BUCKET) == []


def test_unchanged_lines_are_checked_without_downloading_them(s3, tmp_path, monkeypatch):
    log = write(tmp_path / "anchors.jsonl", "one", "two")
    mirror.sync(log, s3, BUCKET, retain_days=30)
    monkeypatch.setattr(s3, "get_object", lambda **kwargs: pytest.fail("downloaded an unchanged line"))
    assert mirror.check(log, s3, BUCKET) == []
