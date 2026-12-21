"""AC-09 unit tests: trail of record, continuity, log protection, retention, IPE, adapters."""

from __future__ import annotations

import json
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from itgc.adapters.aws_iam import LiveAwsTransport
from itgc.adapters.aws_logging import CloudTrailConfig, parse_bucket, parse_selection
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    BucketConfig,
    EventSelection,
    Trail,
    TrailStatus,
)
from itgc.config import AuditPeriod, LoggingPolicy, RunConfig
from itgc.controls.ac09_audit_logging.control import (
    AC09AuditLogging,
    AC09Populations,
    protection,
    retention,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
ACCT = "111122223333"
PERIOD = AuditPeriod.model_validate({"start": "2025-10-01", "end": "2026-09-30",
                                     "label": "FY2026"})
WRITE = {"Effect": "Allow", "Principal": {"Service": "cloudtrail.amazonaws.com"},
         "Action": "s3:PutObject", "Resource": "arn:aws:s3:::logs/*"}


def arn(name: str, region: str = "us-east-1") -> str:
    return f"arn:aws:cloudtrail:{region}:{ACCT}:trail/{name}"


def trail(name: str = "main", *, multi: bool = True, validation: bool = True,
          bucket: str = "logs", prefix: str | None = None) -> Trail:
    return Trail(name, arn(name), "us-east-1", multi, False, validation, bucket, prefix, None,
                 None)


def bucket(name: str = "logs", *, versioning: str | None = "Enabled", mfa: bool = False,
           lock: dict[str, Any] | None = None, statements: list[dict[str, Any]] | None = None,
           rules: list[dict[str, Any]] | None = None) -> BucketConfig:
    return BucketConfig(name, {"Statement": [WRITE, *(statements or [])]}, versioning, mfa,
                        lock, lock is not None, rules or [])


LOCKED = bucket(lock={"mode": "COMPLIANCE", "days": 400})
STATUS = TrailStatus(True, NOW - timedelta(minutes=20), None, datetime(2024, 1, 1, tzinfo=UTC),
                     None)


def ct_event(name: str, when: datetime, target: str = "main", read_only: bool = False
             ) -> AuditEvent:
    return AuditEvent(f"{name}{when}", when, name, "cloudtrail.amazonaws.com", "ops", read_only,
                      (("AWS::CloudTrail::Trail", arn(target)),))


def build(
    *,
    trails: list[Trail] | None = None,
    listed: dict[str, str] | None = None,
    statuses: dict[str, TrailStatus] | None = None,
    selections: dict[str, EventSelection] | None = None,
    buckets: list[BucketConfig] | None = None,
    events: list[AuditEvent] | None = None,
    coverage: datetime = datetime(2025, 9, 1, tzinfo=UTC),
) -> AC09Populations:
    trails = trails if trails is not None else [trail()]
    buckets = buckets if buckets is not None else [LOCKED]
    log = AuditLog("EventSource=cloudtrail.amazonaws.com", events or [],
                   datetime(2025, 10, 1, tzinfo=UTC), NOW, coverage)
    return AC09Populations(
        trails=sourced(trails, "E-001"),
        all_trails=sourced(listed if listed is not None else
                           {t.arn: t.home_region for t in trails}, "E-002"),
        statuses=sourced(statuses or {t.arn: STATUS for t in trails}, "E-003"),
        selectors=sourced(selections or {t.arn: EventSelection(True, "All", 0) for t in trails},
                          "E-004"),
        buckets={b.bucket: sourced(b, f"E-1{i}") for i, b in enumerate(buckets)},
        changes=sourced(log, "E-005"), period=PERIOD,
        policy=LoggingPolicy.model_validate({}), extracted_at=NOW, region="us-east-1")


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: AC09Populations, ctx: RunContext) -> dict[str, AttributeResult]:
    ctl = AC09AuditLogging()
    occ = ctl.occurrences(p, ctx)[0]
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B", "C", "D"])}


def flags(p: AC09Populations, ctx: RunContext) -> str:
    return "".join(r.result.value[0] for r in results(p, ctx).values())


def test_compliant_configuration(ctx: RunContext) -> None:
    p = build()
    assert flags(p, ctx) == "PPPP"
    assert AC09AuditLogging().occurrences(p, ctx)[0].key == f"AWS account:{ACCT}"


@pytest.mark.parametrize(("kwargs", "why"), [
    ({"trails": [trail(multi=False)]}, "single-region"),
    ({"statuses": {arn("main"): replace(STATUS, is_logging=False)}}, "not logging"),
    ({"selections": {arn("main"): EventSelection(False, "", 3)}}, "management events"),
    ({"selections": {arn("main"): EventSelection(True, "WriteOnly", 0)}}, "WriteOnly"),
])
def test_no_trail_of_record(ctx: RunContext, kwargs: dict[str, Any], why: str) -> None:
    r = results(build(**kwargs), ctx)
    assert r["A"].result is Result.EXCEPTION and why in r["A"].comment
    assert {r[a].result for a in "BCD"} == {Result.NA}


def test_best_qualifying_trail_is_relied_on(ctx: RunContext) -> None:
    p = build(trails=[trail("a", validation=False, bucket="open"), trail("b")],
              buckets=[bucket("open", versioning=None), LOCKED])
    assert p.of_record is not None and p.of_record.name == "b"
    assert flags(p, ctx) == "PPPP"


def test_logging_gap_in_period(ctx: RunContext) -> None:
    stop = datetime(2026, 3, 14, 2, 10, tzinfo=UTC)
    ev = [ct_event("StopLogging", stop), ct_event("StartLogging", stop + timedelta(hours=7)),
          ct_event("StopLogging", datetime(2026, 11, 1, tzinfo=UTC))]  # after the period
    r = results(build(events=ev), ctx)["A"]
    assert r.result is Result.EXCEPTION and "7h00m" in r.comment and "2026-11" not in r.comment


@pytest.mark.parametrize(("event", "text"), [
    ("CreateTrail", "after the period began"), ("DeleteTrail", "trail deleted")])
def test_trail_created_or_deleted_in_period(ctx: RunContext, event: str, text: str) -> None:
    r = results(build(events=[ct_event(event, datetime(2026, 2, 1, tzinfo=UTC))]), ctx)["A"]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_validation_off(ctx: RunContext) -> None:
    assert results(build(trails=[trail(validation=False)]), ctx)["B"].result is Result.EXCEPTION


DENY_DELETE = {"Sid": "NoDelete", "Effect": "Deny", "Principal": "*",
               "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"],
               "Resource": "arn:aws:s3:::logs/*"}


@pytest.mark.parametrize(("b", "ok", "text"), [
    (LOCKED, True, "COMPLIANCE"),
    (bucket(lock={"mode": "GOVERNANCE", "days": 30}), True, "can be bypassed"),
    (bucket(mfa=True), True, "MFA delete"),
    (bucket(statements=[DENY_DELETE]), True, "NoDelete"),
    (bucket(statements=[{**DENY_DELETE, "Condition": {
        "ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::1:role/break-glass"}}}]), True,
     "all but named"),
    (bucket(statements=[{**DENY_DELETE, "Action": "s3:*", "Condition": {
        "Bool": {"aws:SecureTransport": "false"}}}]), False, "no bucket policy"),
    (bucket(), False, "MFA delete off"),
    (bucket(versioning=None), False, "never enabled"),
])
def test_protection(b: BucketConfig, ok: bool, text: str) -> None:
    got, why = protection(b, 365)
    assert got is ok and text in why


@pytest.mark.parametrize(("rules", "prefix", "ok"), [
    ([], None, True),
    ([{"ID": "r", "Status": "Enabled", "Filter": {"Prefix": ""}, "Expiration": {"Days": 90}}],
     None, False),
    ([{"ID": "r", "Status": "Disabled", "Filter": {}, "Expiration": {"Days": 90}}], None, True),
    ([{"ID": "r", "Status": "Enabled", "Filter": {"Prefix": "other/"},
       "Expiration": {"Days": 90}}], "sec", True),
    ([{"ID": "r", "Status": "Enabled", "Filter": {"Prefix": "sec/"},
       "Expiration": {"Days": 90}}], "sec", False),
    ([{"ID": "r", "Status": "Enabled", "Prefix": "", "Expiration": {"Days": 400}}], None, True),
    ([{"ID": "r", "Status": "Enabled", "Filter": {}, "Expiration": {"Date": "2027-01-01"}}],
     None, False),
])
def test_retention(rules: list[dict[str, Any]], prefix: str | None, ok: bool) -> None:
    assert retention(bucket(rules=rules), trail(prefix=prefix), 365)[0] is ok


# ---------------------------------------------------------------- IPE


def ipe(p: AC09Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in AC09AuditLogging().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_trail_in_other_region_is_explained(ctx: RunContext) -> None:
    listed = {arn("main"): "us-east-1", arn("eu", "eu-west-1"): "eu-west-1",
              arn("hidden"): "us-east-1"}
    r = ipe(build(listed=listed), ctx)["IPE-AC09-01"]
    assert len(r.explained) == 1 and [d.key for d in r.unexplained] == [arn("hidden")]


def test_ipe_delivery(ctx: RunContext) -> None:
    stale = replace(STATUS, latest_delivery=NOW - timedelta(days=3), latest_delivery_error="x")
    r = ipe(build(statuses={arn("main"): stale}), ctx)["IPE-AC09-02"]
    assert {d.side for d in r.unexplained} == {"No recent delivery", "Delivery error"}
    no_write = replace(LOCKED, policy={"Statement": []})
    r = ipe(build(buckets=[no_write]), ctx)["IPE-AC09-02"]
    assert r.unexplained[0].side.startswith("Bucket policy")


def test_ipe_status_without_event(ctx: RunContext) -> None:
    st = replace(STATUS, stop_logging=datetime(2026, 3, 14, 2, 10, tzinfo=UTC))
    r = ipe(build(statuses={arn("main"): st}), ctx)["IPE-AC09-03"]
    assert r.result is IPEResult.EXCEPTION and "StopLogging" in r.unexplained[0].side
    ev = [ct_event("StopLogging", datetime(2026, 3, 14, 2, 10, 30, tzinfo=UTC))]
    assert ipe(build(statuses={arn("main"): st}, events=ev), ctx)["IPE-AC09-03"].result \
        is IPEResult.PASS


def test_ipe_history_coverage(ctx: RunContext) -> None:
    r = ipe(build(coverage=datetime(2026, 9, 1, tzinfo=UTC)), ctx)["IPE-AC09-03"]
    assert r.unexplained[0].key == "CloudTrail coverage" and r.alternative_procedures


# ---------------------------------------------------------------- adapters


@pytest.mark.parametrize(("body", "expected"), [
    ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]},
     EventSelection(True, "All", 0)),
    ({"EventSelectors": [{"ReadWriteType": "WriteOnly", "IncludeManagementEvents": True,
                          "DataResources": [{"Type": "AWS::S3::Object"}]}]},
     EventSelection(True, "WriteOnly", 1)),
    ({"EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": False}]},
     EventSelection(False, "", 0)),
    ({"AdvancedEventSelectors": [{"FieldSelectors": [
        {"Field": "eventCategory", "Equals": ["Management"]}]}]}, EventSelection(True, "All", 0)),
    ({"AdvancedEventSelectors": [
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["true"]}]},
        {"FieldSelectors": [{"Field": "eventCategory", "Equals": ["Management"]},
                            {"Field": "readOnly", "Equals": ["false"]}]}]},
     EventSelection(True, "All", 0)),
])
def test_parse_selection(body: dict[str, Any], expected: EventSelection) -> None:
    assert parse_selection(body) == expected


def test_parse_bucket_errors_are_absent_settings() -> None:
    err = {"Error": {"Code": "x"}}
    b = parse_bucket("logs", {"GetBucketPolicy": err, "GetBucketVersioning": {},
                              "GetObjectLockConfiguration": err,
                              "GetBucketLifecycleConfiguration": err})
    assert (b.policy, b.versioning, b.object_lock_enabled, b.lifecycle_rules) == (
        None, None, False, [])


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield


def test_trail_and_bucket_live(aws_env: None, tmp_path: Path) -> None:
    s3 = boto3.client("s3")
    s3.create_bucket(Bucket="audit-trail-logs")
    s3.put_bucket_policy(Bucket="audit-trail-logs", Policy=json.dumps({"Statement": [WRITE]}))
    s3.put_bucket_versioning(Bucket="audit-trail-logs",
                             VersioningConfiguration={"Status": "Enabled"})
    ct = boto3.client("cloudtrail")
    ct.create_trail(Name="main", S3BucketName="audit-trail-logs", IsMultiRegionTrail=True,
                    EnableLogFileValidation=True)
    ct.start_logging(Name="main")
    src = CloudTrailConfig(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path, "live"),
                           "arn:test", "us-east-1")
    trails = src.trails().value
    assert [(t.name, t.multi_region, t.log_file_validation) for t in trails] == [
        ("main", True, True)]
    assert list(src.trail_names().value.values()) == ["us-east-1"]
    assert src.statuses([trails[0].arn]).value[trails[0].arn].is_logging is True
    b = src.bucket("audit-trail-logs")
    assert b.value.versioning == "Enabled" and b.value.policy is not None
    assert b.value.object_lock is None and b.value.lifecycle_rules == []
    assert b.evidence.raw_path == "evidence/aws/s3/audit-trail-logs.json"


def test_account_with_no_trails_is_named_from_the_caller(ctx: RunContext) -> None:
    """Found on a live sandbox run: with no trails the occurrence was 'AWS account:(unknown)'."""
    p = build(trails=[])
    assert p.account_id == "(unknown)"  # the test evidence records no caller
    caller = "arn:aws:iam::210987654321:user/auditor"
    p = replace(p, trails=replace(p.trails, evidence=replace(p.trails.evidence,
                                                             caller_identity=caller)))
    assert p.account_id == "210987654321"
    assert build().account_id == arn("main").split(":")[4]  # a trail ARN still wins
