"""OP-02 unit tests: required tests, support tracing, result review, IPE, adapters."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from itgc.adapters.aws_backup import AwsBackup
from itgc.adapters.aws_iam import RawResponse
from itgc.adapters.capabilities import (
    BackupJob,
    BackupSelection,
    Incident,
    RestoreJob,
    RestoreJobs,
    RestoreTest,
)
from itgc.adapters.csv_reports import RestoreTestRow, parse_rows
from itgc.config import AuditPeriod, RunConfig
from itgc.controls.op02_restore_testing.control import (
    OP02Populations,
    OP02RestoreTesting,
    windows,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import IPECheckResult, IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

PERIOD = AuditPeriod.model_validate({"start": "2025-10-01", "end": "2026-03-31",
                                     "label": "H1"})
DB = "arn:aws:rds:us-east-1:1:db:ledger"
OTHER = "arn:aws:rds:us-east-1:1:db:recon"
SEL = BackupSelection("plan1", "sel1", "dbs", datetime(2024, 1, 1, tzinfo=UTC), (DB,), False)
Q1 = "ledger 2025-10-01 to 2025-12-31"
Q2 = "ledger 2026-01-01 to 2026-03-31"


def backup(rp: str, resource: str = DB, day: date = date(2025, 11, 10)) -> BackupJob:
    c = datetime(day.year, day.month, day.day, 5, tzinfo=UTC)
    return BackupJob(f"B-{rp}", "COMPLETED", "", resource, "RDS", "vault", "plan1", "rule1",
                     c, c + timedelta(minutes=20), rp)


def restore(jid: str, rp: str, day: date, status: str = "COMPLETED",
            validation: str | None = None) -> RestoreJob:
    c = datetime(day.year, day.month, day.day, 14, tzinfo=UTC)
    return RestoreJob(jid, status, "", rp, "arn:x", "RDS", c, c + timedelta(minutes=40), None,
                      validation)


def logged(tid: str, jid: str | None, rp: str | None, day: date, result: str = "Pass", *,
             reviewer: str | None = "rev@x", reviewed: date | None = None,
             issue: str | None = None, resource: str = DB) -> RestoreTest:
    return RestoreTest(tid, resource, rp, jid, day, "tester@x", result, "row counts agreed",
                       reviewer, reviewed or day + timedelta(days=1), issue)


Q1_DAY, Q2_DAY = date(2025, 11, 11), date(2026, 2, 11)  # Tuesday, Wednesday


def build(tests: list[RestoreTest] | None = None, restores: list[RestoreJob] | None = None,
          *, described: dict[str, RestoreJob | None] | None = None,
          history: list[BackupJob] | None = None, selections: list[BackupSelection] | None = None,
          incidents: list[Incident] | None = None, params: dict[str, str] | None = None
          ) -> OP02Populations:
    if tests is None:
        tests = [logged("T1", "R1", "rp1", Q1_DAY), logged("T2", "R2", "rp2", Q2_DAY)]
        restores = [restore("R1", "rp1", Q1_DAY), restore("R2", "rp2", Q2_DAY)]
    history = history if history is not None else [backup("rp1"), backup("rp2")]
    return OP02Populations(
        tests=Sourced(tests, replace(fake_evidence("E-1"), parameters=params if params is not None
                                     else {"tested_from": "2025-10-01",
                                           "tested_to": "2026-04-30"})),
        restores=sourced(RestoreJobs(restores or [], described or {}), "E-2"),
        selections=sourced(selections if selections is not None else [SEL], "E-3"),
        history=sourced(history, "E-4"), incidents=sourced(incidents or [], "E-5"),
        period=PERIOD, frequency_months=3, review_days=10)


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), datetime(2026, 5, 1, tzinfo=UTC))


def results(p: OP02Populations, ctx: RunContext, key: str = Q1) -> dict[str, AttributeResult]:
    ctl = OP02RestoreTesting()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B"])}


# ------------------------------------------------------------------- population


def test_windows_cover_the_period() -> None:
    assert windows(PERIOD, 3) == [(date(2025, 10, 1), date(2025, 12, 31)),
                                  (date(2026, 1, 1), date(2026, 3, 31))]
    assert len(windows(PERIOD, 1)) == 6 and windows(PERIOD, 12)[0][1] == date(2026, 3, 31)


def test_required_from_first_window_after_assignment(ctx: RunContext) -> None:
    late = replace(SEL, created_at=datetime(2025, 10, 20, tzinfo=UTC))
    keys = [o.key for o in OP02RestoreTesting().occurrences(build(selections=[late]), ctx)]
    assert keys == [Q2]


def test_compliant(ctx: RunContext) -> None:
    for key in (Q1, Q2):
        r = results(build(), ctx, key)
        assert (r["A"].result, r["B"].result) == (Result.PASS, Result.PASS)


# ------------------------------------------------------------------- attribute A


def test_no_test_in_window(ctx: RunContext) -> None:
    p = build([logged("T2", "R2", "rp2", Q2_DAY)], [restore("R2", "rp2", Q2_DAY)])
    r = results(p, ctx)
    assert r["A"].result is Result.EXCEPTION and r["B"].result is Result.NA


@pytest.mark.parametrize(("test", "restores", "history", "text"), [
    (logged("T1", None, "rp1", Q1_DAY), [], None, "no restore job recorded"),
    (logged("T1", "R1", "rp1", Q1_DAY), [], None, "not found in AWS Backup"),
    (logged("T1", "R1", "rp1", Q1_DAY), [restore("R1", "rp9", Q1_DAY)], None,
     "different recovery point"),
    (logged("T1", "R1", "rp1", Q1_DAY), [restore("R1", "rp1", Q1_DAY)], [],
     "not traceable to a backup"),
    (logged("T1", "R1", "rp1", Q1_DAY), [restore("R1", "rp1", Q1_DAY)],
     [backup("rp1", OTHER)], "is a backup of recon"),
    (logged("T1", "R1", "rp1", Q1_DAY), [restore("R1", "rp1", date(2026, 1, 5))], None,
     "outside the window"),
])
def test_unsupported_tests(ctx: RunContext, test: RestoreTest, restores: list[RestoreJob],
                           history: list[BackupJob] | None, text: str) -> None:
    r = results(build([test], restores, history=history), ctx)["A"]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_described_job_supports_test(ctx: RunContext) -> None:
    p = build([logged("T1", "R1", "rp1", Q1_DAY)], [],
              described={"R1": restore("R1", "rp1", Q1_DAY)})
    assert results(p, ctx)["A"].result is Result.PASS


# ------------------------------------------------------------------- attribute B


@pytest.mark.parametrize(("test", "job", "text"), [
    (logged("T1", "R1", "rp1", Q1_DAY), restore("R1", "rp1", Q1_DAY, "FAILED"),
     "ended FAILED, but the log records Pass"),
    (logged("T1", "R1", "rp1", Q1_DAY), restore("R1", "rp1", Q1_DAY, validation="FAILED"),
     "AWS Backup validation FAILED"),
    (logged("T1", "R1", "rp1", Q1_DAY, reviewer="tester@x"), restore("R1", "rp1", Q1_DAY),
     "reviewed by the tester"),
    (logged("T1", "R1", "rp1", Q1_DAY, reviewer=None), restore("R1", "rp1", Q1_DAY),
     "not reviewed"),
    (logged("T1", "R1", "rp1", Q1_DAY, reviewed=date(2025, 12, 5)),
     restore("R1", "rp1", Q1_DAY), "16 business days"),
    (logged("T1", "R1", "rp1", Q1_DAY, "Fail"), restore("R1", "rp1", Q1_DAY, "FAILED"),
     "failed and was not retested"),
    (replace(logged("T1", "R1", "rp1", Q1_DAY), validation_performed=""),
     restore("R1", "rp1", Q1_DAY), "no validation documented"),
])
def test_result_exceptions(ctx: RunContext, test: RestoreTest, job: RestoreJob,
                           text: str) -> None:
    r = results(build([test], [job]), ctx)["B"]
    assert r.result is Result.EXCEPTION and text.lower() in r.comment.lower()


def _retest(issue: str | None) -> OP02Populations:
    later = Q1_DAY + timedelta(days=7)
    return build([logged("T1", "R1", "rp1", Q1_DAY, "Fail", issue=issue),
                  logged("T2", "R2", "rp2", later)],
                 [restore("R1", "rp1", Q1_DAY, "FAILED"), restore("R2", "rp2", later)],
                 incidents=[Incident("INC-9", "restore failed", "Backup", "P3", None, "R1",
                                     datetime(2025, 11, 11, 15, tzinfo=UTC),
                                     datetime(2025, 11, 14, tzinfo=UTC), "Closed", None, None,
                                     None)])


def test_failed_then_retested(ctx: RunContext) -> None:
    r = results(_retest("INC-9"), ctx)["B"]
    assert r.result is Result.PASS and "followed up under INC-9" in r.comment
    r = results(_retest(None), ctx)["B"]
    assert r.result is Result.EXCEPTION and "Failed test T1 has no incident" in r.comment


# ------------------------------------------------------------------------- IPE


def ipe(p: OP02Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in OP02RestoreTesting().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_log_integrity(ctx: RunContext) -> None:
    tests = [logged("T1", None, "rp1", Q1_DAY), logged("T1", "R2", "rp2", Q2_DAY)]
    r = ipe(build(tests, [restore("R2", "rp2", Q2_DAY)],
                  params={"tested_from": "2025-11-01", "tested_to": "2026-04-30"}),
            ctx)["IPE-OP02-01"]
    assert {d.side for d in r.unexplained} == {
        "Window does not cover the period", "Duplicate test ID", "Test without system reference"}


def test_ipe_log_vs_aws(ctx: RunContext) -> None:
    op = restore("R9", "rp1", date(2026, 3, 2))
    stray = restore("R8", "rp1", date(2026, 3, 3))
    inc = Incident("INC-5", "Restore after deletion", "Backup", "P2", None, "R9",
                   datetime(2026, 3, 2, tzinfo=UTC), None, "Open", None, None, None)
    restores = [restore("R1", "rp1", Q1_DAY + timedelta(days=1)), op, stray]
    tests = [logged("T1", "R1", "rp1", Q1_DAY), logged("T2", "R2", "rp2", Q2_DAY)]
    r = ipe(build(tests, restores, incidents=[inc]), ctx)["IPE-OP02-02"]
    assert {(d.key, d.side) for d in r.unexplained} == {
        ("R1", "Field differs: date"), ("R2", "Logged restore job not found in AWS Backup"),
        ("R8", "Restore job in AWS Backup, not in the test log")}
    assert [d.key for d in r.explained] == ["R9"]


def test_ipe_scope(ctx: RunContext) -> None:
    tagged = replace(SEL, selection_id="s2", resources=(), conditional=True)
    both = replace(SEL, resources=(DB, OTHER))
    tests = [logged("T1", "R1", "rp1", Q1_DAY),
             logged("T3", "R3", "rp3", Q1_DAY, resource="arn:aws:rds:us-east-1:1:db:old")]
    r = ipe(build(tests, [restore("R1", "rp1", Q1_DAY)], selections=[both, tagged]),
            ctx)["IPE-OP02-03"]
    assert {d.side for d in r.unexplained} == {"Assignment by tag or condition",
                                               "Tested, not assigned to a backup plan"}
    assert [d.key for d in r.explained] == ["recon"]


# --------------------------------------------------------------------- adapters


def test_restore_log_rows() -> None:
    hdr = ("test_id,resource_arn,recovery_point_arn,restore_job_id,test_date,"
           "performed_by_email,result,validation_performed,reviewed_by_email,reviewed_at,"
           "issue_ref\n")
    (row,) = parse_rows((hdr + f"T1,{DB},rp,R1,2026-01-05,a@x,Pass,ok,b@x,2026-01-06,\n")
                        .encode(), RestoreTestRow, "r.csv")
    assert row.reviewed_at == date(2026, 1, 6) and row.issue_ref is None


class StubTransport:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def read(self, service: str, operation: str, params: dict[str, object],
             allowed_errors: tuple[str, ...] = ()) -> RawResponse:
        self.calls.append(f"{operation} {params.get('RestoreJobId', '')}".strip())
        job = {"RestoreJobId": "OLD", "Status": "COMPLETED", "RecoveryPointArn": "rp",
               "CreationDate": "2025-11-11T14:00:00Z", "ValidationStatus": "SUCCESSFUL",
               "CreatedBy": {"RestoreTestingPlanArn": "arn:plan"}}
        body = {"ListRestoreJobs": [{"RestoreJobs": [{**job, "RestoreJobId": "NEW"}]}],
                "DescribeRestoreJob": job if params.get("RestoreJobId") == "OLD" else
                {"Error": {"Code": "ResourceNotFoundException", "Message": "x"}}}[operation]
        assert operation != "DescribeRestoreJob" or "ResourceNotFoundException" in allowed_errors
        now = datetime.now(UTC)
        return RawResponse(json_bytes(body), f"{service}:{operation}", params, now, now, now)


def test_restore_jobs_listing_and_describe(tmp_path: Path) -> None:
    t = StubTransport()
    src = AwsBackup(t, EvidenceStore(tmp_path, "live"), "arn:test", "us-east-1")  # type: ignore[arg-type]
    jobs = src.restore_jobs(["NEW", "OLD", "GONE"]).value
    assert t.calls == ["ListRestoreJobs", "DescribeRestoreJob GONE", "DescribeRestoreJob OLD"]
    old = jobs.get("OLD")
    assert old is not None and old.testing_plan_arn == "arn:plan"
    assert old.validation_status == "SUCCESSFUL"
    assert jobs.get("NEW") is not None and jobs.get("GONE") is None
