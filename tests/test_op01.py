"""OP-01 unit tests: schedules, run matching, attributes, IPE, and the adapters."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import pytest
from moto import mock_aws

from itgc.adapters.aws_backup import AwsBackup, parse_selection
from itgc.adapters.aws_iam import LiveAwsTransport, RawResponse
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    BackupJob,
    BackupRule,
    BackupSelection,
    Incident,
)
from itgc.adapters.csv_reports import IncidentRow, parse_rows
from itgc.config import AuditPeriod, RunConfig
from itgc.controls._shared.schedules import UnsupportedSchedule, cron_times
from itgc.controls.op01_backup_monitoring.control import (
    OP01BackupMonitoring,
    OP01Populations,
    resource_name,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import IPECheckResult, IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

PERIOD = AuditPeriod.model_validate({"start": "2026-03-01", "end": "2026-03-31",
                                     "label": "Mar"})
DB = "arn:aws:rds:us-east-1:1:db:ledger"
RULE = BackupRule("plan1", "daily", datetime(2024, 1, 1, tzinfo=UTC), "rule1", "0500",
                  "cron(0 5 ? * * *)", "Etc/UTC", 60, "vault")
SEL = BackupSelection("plan1", "sel1", "dbs", datetime(2024, 1, 1, tzinfo=UTC), (DB,), False)
NOW = datetime(2026, 4, 20, 12, tzinfo=UTC)


def at(day: int, h: int = 5, m: int = 4) -> datetime:
    return datetime(2026, 3, day, h, m, tzinfo=UTC)


def job(day: int, state: str = "COMPLETED", *, jid: str | None = None, minutes: int = 4,
        plan: str | None = "plan1", resource: str = DB, created: datetime | None = None
        ) -> BackupJob:
    c = created or at(day, m=minutes)
    return BackupJob(jid or f"J{day}-{minutes}", state, "", resource, "RDS", "vault", plan,
                     "rule1" if plan else None, c, c + timedelta(minutes=20))


def incident(ref: str, opened: datetime, resolved: datetime | None, iid: str = "INC-1"
             ) -> Incident:
    return Incident(iid, "Backup failed", "Backup", "P3", "AWS Backup", ref, opened, resolved,
                    "Closed" if resolved else "Open", None, None, None)


def build(jobs: list[BackupJob] | None = None, incidents: list[Incident] | None = None, *,
          api: list[BackupJob] | None = None, rules: list[BackupRule] | None = None,
          selections: list[BackupSelection] | None = None,
          events: list[AuditEvent] | None = None,
          report_params: dict[str, str] | None = None) -> OP01Populations:
    jobs = jobs if jobs is not None else [job(d) for d in range(1, 32)]
    params = report_params if report_params is not None else {
        "created_from": "2026-03-01", "created_to": "2026-04-19"}
    log = AuditLog("EventSource=backup.amazonaws.com", events or [], at(1, 0, 0),
                   datetime(2026, 3, 31, 23, 59, tzinfo=UTC), datetime(2025, 1, 1, tzinfo=UTC))
    return OP01Populations(
        report=Sourced(jobs, replace(fake_evidence("E-1"), parameters=params)),
        api_jobs=Sourced(api if api is not None else in_api_window(jobs),
                         replace(fake_evidence("E-2"), source_as_of=NOW)),
        rules=sourced(rules if rules is not None else [RULE], "E-3"),
        selections=sourced(selections if selections is not None else [SEL], "E-4"),
        changes=sourced(log, "E-5"),
        incidents=Sourced(incidents or [], replace(fake_evidence("E-6"), parameters={
            "opened_from": "2026-01-01", "opened_to": "2026-04-19"})),
        period=PERIOD, sla_days=2, extracted_at=NOW)


def in_api_window(jobs: list[BackupJob]) -> list[BackupJob]:
    return [j for j in jobs if j.created_at >= NOW - timedelta(days=30)]


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: OP01Populations, ctx: RunContext, key: str) -> dict[str, AttributeResult]:
    ctl = OP01BackupMonitoring()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B"])}


def with_day(day: int, *replacement: BackupJob) -> list[BackupJob]:
    return [*(job(d) for d in range(1, 32) if d != day), *replacement]


# ------------------------------------------------------------------ schedules


@pytest.mark.parametrize(("expr", "count", "first"), [
    ("cron(0 5 ? * * *)", 31, at(1, 5, 0)),
    ("cron(30 2 ? * MON-FRI *)", 22, at(2, 2, 30)),
    ("cron(0 0/6 * * ? *)", 124, at(1, 0, 0)),
    ("cron(0 3 1,15 * ? *)", 2, at(1, 3, 0)),
    ("cron(0 3 ? JAN-FEB * *)", 0, None),
    ("cron(0 3 ? * SUN 2026)", 5, at(1, 3, 0)),
])
def test_cron_times(expr: str, count: int, first: datetime | None) -> None:
    times = cron_times(expr, at(1, 0, 0), datetime(2026, 3, 31, 23, 59, tzinfo=UTC))
    assert len(times) == count and (times[0] if times else None) == first


def test_cron_timezone() -> None:
    times = cron_times("cron(0 5 ? * * *)", at(1, 0, 0), at(2, 23, 0), "America/New_York")
    assert times[0] == at(1, 10, 0)


@pytest.mark.parametrize("expr", ["rate(1 day)", "cron(0 5 L * ? *)", "cron(0 5 ? * 2#1 *)",
                                  "cron(0 25 ? * * *)", "cron(0 5 * *)"])
def test_cron_rejects_unsupported(expr: str) -> None:
    with pytest.raises(UnsupportedSchedule):
        cron_times(expr, at(1), at(2))


def test_resource_name() -> None:
    assert resource_name(DB) == "ledger"
    assert resource_name("arn:aws:s3:::exports") == "exports"
    assert resource_name("arn:aws:dynamodb:us-east-1:1:table/fx") == "fx"


# ------------------------------------------------------------------- population


def test_runs_follow_schedule_and_assignment_date(ctx: RunContext) -> None:
    late_sel = replace(SEL, created_at=at(10, 12, 0))
    p = build([job(d) for d in range(11, 32)], selections=[late_sel])
    keys = [o.key for o in OP01BackupMonitoring().occurrences(p, ctx)]
    assert keys[0] == "ledger 2026-03-11 05:00" and len(keys) == 21


def test_missed_run_is_in_population(ctx: RunContext) -> None:
    p = build(with_day(9))
    assert p.runs["ledger 2026-03-09 05:00"].status == "Missed"
    r = results(p, ctx, "ledger 2026-03-09 05:00")
    assert r["A"].result is Result.EXCEPTION and "No backup job started" in r["A"].comment


def test_retry_in_start_window(ctx: RunContext) -> None:
    p = build(with_day(9, job(9, "FAILED"), job(9, minutes=50)))
    assert len(p.runs) == 31
    r = results(p, ctx, "ledger 2026-03-09 05:00")
    assert r["A"].result is Result.PASS and "after 1 failed attempt" in r["A"].comment
    assert r["B"].result is Result.NA


def test_job_outside_window_and_on_demand_are_own_runs(ctx: RunContext) -> None:
    late = job(9, created=at(9, 8, 0))
    od = job(12, plan=None, created=at(12, 21, 0))
    p = build(with_day(9, late, od))
    kinds = {k: r.kind for k, r in p.runs.items() if not r.scheduled}
    assert kinds == {"ledger unscheduled 2026-03-09 08:00": "Unscheduled",
                     "ledger on-demand 2026-03-12 21:00": "On-demand"}
    assert p.runs["ledger 2026-03-09 05:00"].status == "Missed"


# ------------------------------------------------------------------- attributes


def test_failure_without_incident(ctx: RunContext) -> None:
    r = results(build(with_day(9, job(9, "FAILED"))), ctx, "ledger 2026-03-09 05:00")
    assert r["A"].result is Result.EXCEPTION and r["B"].result is Result.NA
    assert "next successful backup 2026-03-10" in r["B"].comment


def test_failure_resolved_in_sla(ctx: RunContext) -> None:  # 2026-03-09 is a Monday
    inc = incident("J9-4", at(9, 7), at(10, 15))
    r = results(build(with_day(9, job(9, "FAILED")), [inc]), ctx, "ledger 2026-03-09 05:00")
    assert (r["A"].result, r["B"].result) == (Result.PASS, Result.PASS)


@pytest.mark.parametrize(("inc", "text"), [
    (incident("J9-4", at(9, 7), at(13, 15)), "4 business days"),
    (incident("ledger", at(9, 7), None), "not resolved"),
])
def test_failure_resolved_late(ctx: RunContext, inc: Incident, text: str) -> None:
    r = results(build(with_day(9, job(9, "FAILED")), [inc]), ctx, "ledger 2026-03-09 05:00")
    assert r["A"].result is Result.PASS
    assert r["B"].result is Result.EXCEPTION and text in r["B"].comment


def test_resolved_but_no_successful_backup_until_late(ctx: RunContext) -> None:
    jobs = [*(job(d) for d in range(1, 9)), *(job(d, "FAILED") for d in range(9, 14)),
            *(job(d) for d in range(14, 32))]
    inc = incident("ledger", at(9, 7), at(9, 12))
    r = results(build(jobs, [inc]), ctx, "ledger 2026-03-09 05:00")["B"]
    assert r.result is Result.EXCEPTION and "Next successful backup 2026-03-14" in r.comment


def test_incident_linked_by_resource_within_window(ctx: RunContext) -> None:
    far = incident("ledger", at(9, 7) + timedelta(days=8), at(20, 7))
    r = results(build(with_day(9, job(9, "FAILED")), [far]), ctx, "ledger 2026-03-09 05:00")
    assert r["A"].result is Result.EXCEPTION


# ------------------------------------------------------------------------- IPE


def ipe(p: OP01Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in OP01BackupMonitoring().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_report_vs_api(ctx: RunContext) -> None:
    jobs = [job(d) for d in range(1, 32)]
    api = [replace(jobs[-1], state="FAILED"), *in_api_window(jobs)[:-1],
           job(0, created=datetime(2026, 4, 20, 5, 4, tzinfo=UTC), jid="NEW"),
           job(0, created=datetime(2026, 4, 1, 5, 4, tzinfo=UTC), jid="GONE")]
    r = ipe(build(jobs, api=api), ctx)["IPE-OP01-01"]
    assert {(d.key, d.side) for d in r.unexplained} == {
        ("J31-4", "Field differs: state"), ("GONE", "In AWS Backup, not in the job history")}
    assert [d.key for d in r.explained] == ["NEW"]  # created after the history's last day


def test_ipe_report_window(ctx: RunContext) -> None:
    r = ipe(build(report_params={"created_from": "2026-03-05", "created_to": "2026-04-19"}),
            ctx)["IPE-OP01-01"]
    assert r.unexplained[0].side == "History does not cover the period"


def test_ipe_schedule(ctx: RunContext) -> None:
    tagged = replace(SEL, selection_id="sel2", resources=(), conditional=True)
    weird = replace(RULE, rule_id="rule2", schedule="cron(0 5 L * ? *)")
    p = build(with_day(9, job(9, created=at(9, 8, 0))), rules=[RULE, weird],
              selections=[SEL, tagged])
    r = ipe(p, ctx)["IPE-OP01-02"]
    assert {d.side for d in r.unexplained} == {
        "Selection uses tags or conditions", "Schedule not evaluated",
        "Job not matched to a due run"}
    assert [d.key for d in r.explained] == ["ledger 2026-03-09 05:00"]


def test_ipe_configuration_changes(ctx: RunContext) -> None:
    def ev(name: str, when: datetime) -> AuditEvent:
        return AuditEvent(name, when, name, "backup.amazonaws.com", "ops", False, ())
    late_sel = replace(SEL, created_at=at(10, 12, 0))
    p = build(selections=[late_sel], events=[
        ev("CreateBackupSelection", at(10, 12, 2)), ev("UpdateBackupPlan", at(20, 9, 0))])
    r = ipe(p, ctx)["IPE-OP01-03"]
    assert [d.key for d in r.explained] == ["CreateBackupSelection 2026-03-10 12:02 UTC"]
    assert [d.key for d in r.unexplained] == ["UpdateBackupPlan 2026-03-20 09:00 UTC"]


def test_ipe_incident_export(ctx: RunContext) -> None:
    bad = [incident("x", at(9), at(8)), incident("y", at(9), at(10), "INC-1")]
    r = ipe(build(incidents=bad), ctx)["IPE-OP01-04"]
    assert {d.side for d in r.unexplained} == {"Resolved before it was opened", "Duplicate ID"}


# --------------------------------------------------------------------- adapters


def test_incident_rows() -> None:
    hdr = ("incident_id,title,category,priority,system,related_ref,opened_at,resolved_at,"
           "status,root_cause,reported_by_email,assigned_to_email\n")
    (row,) = parse_rows((hdr + "INC-1,t,Backup,P2,,,2026-03-01T10:00:00Z,,Open,,,\n").encode(),
                        IncidentRow, "i.csv")
    assert row.priority == "P2" and row.resolved_at is None and row.system is None


def test_parse_selection_conditional() -> None:
    body = {"BackupPlanId": "p", "SelectionId": "s", "CreationDate": "2026-01-01T00:00:00Z",
            "BackupSelection": {"SelectionName": "n", "Resources": [DB, "arn:aws:s3:::*"],
                                "ListOfTags": [], "Conditions": {"StringEquals": []}}}
    sel = parse_selection(body)
    assert sel.resources == (DB,) and sel.conditional


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield


def test_backup_live(aws_env: None, tmp_path: Path) -> None:
    b = boto3.client("backup")
    b.create_backup_vault(BackupVaultName="vault")
    plan = b.create_backup_plan(BackupPlan={"BackupPlanName": "daily", "Rules": [{
        "RuleName": "r", "TargetBackupVaultName": "vault",
        "ScheduleExpression": "cron(0 5 ? * * *)", "StartWindowMinutes": 60}]})
    pid = plan["BackupPlanId"]
    src = AwsBackup(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path, "live"),
                    "arn:test", "us-east-1")
    rules = src.rules().value
    assert [(r.plan_id, r.schedule, r.start_window_minutes) for r in rules] == [
        (pid, "cron(0 5 ? * * *)", 60)]
    assert src.rules().evidence.raw_path == "evidence/aws/backup/BackupPlans.json"


class StubTransport:
    """Backup responses for the calls moto does not implement (jobs, selections)."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, dict[str, object]]] = []

    def read(self, service: str, operation: str, params: dict[str, object],
             allowed_errors: tuple[str, ...] = ()) -> RawResponse:
        self.calls.append((operation, params))
        body = {
            "ListBackupJobs": [{"BackupJobs": [{
                "BackupJobId": "J1", "State": "FAILED", "StatusMessage": "boom",
                "ResourceArn": DB, "ResourceType": "RDS", "BackupVaultName": "vault",
                "CreationDate": "2026-03-01T05:03:00Z",
                "CreatedBy": {"BackupPlanId": "p", "BackupRuleId": "r"}}]}],
            "ListBackupSelections": [{"BackupSelectionsList": [{"SelectionId": "s1"}]}],
            "GetBackupSelection": {"BackupPlanId": "p", "SelectionId": "s1",
                                   "CreationDate": "2026-01-01T00:00:00Z",
                                   "BackupSelection": {"SelectionName": "dbs",
                                                       "Resources": [DB]}},
        }[operation]
        now = datetime.now(UTC)
        return RawResponse(json_bytes(body), f"{service}:{operation}", params, now, now, now)


def test_backup_jobs_and_selections_parse(tmp_path: Path) -> None:
    t = StubTransport()
    src = AwsBackup(t, EvidenceStore(tmp_path, "live"), "arn:test", "us-east-1")  # type: ignore[arg-type]
    (j,) = src.recent_jobs().value
    assert (j.job_id, j.state, j.plan_id, j.rule_id, j.failed) == ("J1", "FAILED", "p", "r", True)
    sel = src.selections(["p", "p"])
    assert sel.value == [BackupSelection("p", "s1", "dbs", datetime(2026, 1, 1, tzinfo=UTC),
                                         (DB,), False)]
    assert ("GetBackupSelection", {"BackupPlanId": "p", "SelectionId": "s1"}) in t.calls
    assert sel.evidence.raw_path == "evidence/aws/backup/BackupSelections.json"
