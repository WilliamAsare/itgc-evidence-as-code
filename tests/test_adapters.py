from __future__ import annotations

from collections.abc import Iterator
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from itgc.adapters.aws_iam import (
    AwsIamDirectory,
    LiveAwsTransport,
    ReadOnlyViolation,
    guard_client,
    is_read_only,
)
from itgc.adapters.csv_reports import (
    CsvReport,
    EmployeeRow,
    ReportFormatError,
    ReviewLineRow,
    parse_rows,
)
from itgc.ipe.evidence_store import EvidenceStore


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield


def test_read_only_allow_list() -> None:
    for op in ("ListUsers", "GetCredentialReport", "GenerateCredentialReport",
               "GetAccountAuthorizationDetails", "LookupEvents", "DescribeTrails",
               "GetTrailStatus", "GetEventSelectors", "ListTrails", "GetBucketPolicy",
               "GetObjectLockConfiguration", "DescribeDBInstances", "DescribeDBParameters",
               "ListBackupJobs", "GetBackupPlan", "GetBackupSelection", "ListRestoreJobs",
               "DescribeRestoreJob", "ListRules", "ListTargetsByRule", "ListStateMachines",
               "ListExecutions"):
        assert is_read_only(op), op
    for op in ("DeleteUser", "CreateUser", "UpdateLoginProfile", "PutUserPolicy",
               "AttachRolePolicy", "TagUser", "StopLogging", "DeleteTrail",
               "PutBucketPolicy", "DeleteObject", "ModifyDBInstance", "StartBackupJob",
               "UpdateBackupPlan", "DeleteBackupVault", "StartRestoreJob",
               "PutRestoreValidationResult", "PutRule", "DisableRule", "StartExecution",
               "StopExecution", "RedriveExecution"):
        assert not is_read_only(op), op


def test_guard_blocks_mutating_call_before_it_is_sent(aws_env: None) -> None:
    iam = boto3.client("iam")
    iam.create_user(UserName="victim")  # unguarded test setup
    guarded = guard_client(boto3.client("iam"))
    with pytest.raises(ReadOnlyViolation, match="DeleteUser"):
        guarded.delete_user(UserName="victim")
    assert [u["UserName"] for u in guarded.list_users()["Users"]] == ["victim"]


def test_live_transport_against_moto(aws_env: None, tmp_path: Path) -> None:
    iam = boto3.client("iam")
    for name in ("alice", "bob"):
        iam.create_user(UserName=name)
    iam.create_role(RoleName="app", AssumeRolePolicyDocument="{}")
    directory = AwsIamDirectory(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path,
                                                                                    "live"))
    users = directory.users()
    assert sorted(u.name for u in users.value) == ["alice", "bob"]
    assert users.evidence.record_count == 2
    assert users.evidence.call.startswith("iam:ListUsers")
    assert directory.roles().value[0].name == "app"
    report = directory.credential_report()
    assert set(report.value.users()) == {"alice", "bob"}
    assert report.evidence.source_as_of is not None
    authz = directory.authorization_details().value
    assert set(authz.users) == {"alice", "bob"}
    # Cached: a second call does not capture a second evidence file.
    assert directory.users().evidence is users.evidence
    assert len(directory.store.records) == 4


def test_parse_rows_validates_columns_and_values() -> None:
    good = (b"emp_id,full_name,email,department,title,manager_emp_id,hire_date,"
            b"termination_date,status\nE1,A B,a@x,IT,Eng,,2024-01-01,,Active\n")
    rows = parse_rows(good, EmployeeRow, "hr.csv")
    assert rows[0].termination_date is None and rows[0].manager_emp_id is None

    with pytest.raises(ReportFormatError, match="columns"):
        parse_rows(b"emp_id,name\nE1,A\n", EmployeeRow, "hr.csv")

    bad = good.replace(b"2024-01-01", b"01/02/2024")
    with pytest.raises(ReportFormatError, match="line 2"):
        parse_rows(bad, EmployeeRow, "hr.csv")


def test_review_line_decision_must_be_known() -> None:
    raw = (b"review_id,principal_name,principal_type,owner_email,reviewer_email,decision,"
           b"decision_date,removal_ticket,removal_date,comment\n"
           b"R1,alice,user,a@x,r@x,Maybe,2026-01-01,,,\n")
    with pytest.raises(ReportFormatError):
        parse_rows(raw, ReviewLineRow, "lines.csv")


def test_csv_report_captures_with_sidecar_metadata(tmp_path: Path) -> None:
    src = tmp_path / "hr.csv"
    src.write_bytes(b"emp_id,full_name,email,department,title,manager_emp_id,hire_date,"
                    b"termination_date,status\r\nE1,A B,a@x,IT,Eng,,2024-01-01,,Active\r\n")
    (tmp_path / "hr.csv.meta.yaml").write_text(
        "report_name: Worker Roster\nsource_system: Workday\ngenerated_by: hr-bot\n"
        "generated_at: 2026-12-18T21:04:00+00:00\nparameters: {as_of: 2026-12-18}\n",
        encoding="utf-8")
    store = EvidenceStore(tmp_path / "run", "live")
    rep = CsvReport(src, store, "client/hr.csv")
    s = rep.load(EmployeeRow)
    assert s.evidence.source_system == "Workday"
    assert "Worker Roster" in s.evidence.call
    assert s.evidence.record_count == 1
    assert (tmp_path / "run" / "evidence" / "client" / "hr.csv").read_bytes() == src.read_bytes()
