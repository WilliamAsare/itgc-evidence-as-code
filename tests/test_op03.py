"""OP-03 unit tests: run building, reruns, disabled rules, attributes, IPE, adapters."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from itgc.adapters.aws_iam import RawResponse
from itgc.adapters.aws_jobs import AwsJobs
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    Incident,
    JobExecution,
    ScheduledRule,
    StateMachine,
)
from itgc.adapters.csv_reports import JobExecutionRow, parse_rows
from itgc.config import AuditPeriod, RunConfig
from itgc.controls.op03_job_monitoring.control import (
    OP03JobMonitoring,
    OP03Populations,
    disabled_spans,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import IPECheckResult, IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

PERIOD = AuditPeriod.model_validate({"start": "2026-03-01", "end": "2026-03-31",
                                     "label": "Mar"})
SM = "arn:aws:states:us-east-1:1:stateMachine:batch"
MACHINE = StateMachine(SM, "batch", datetime(2024, 1, 1, tzinfo=UTC))
RULE = ScheduledRule("nightly", "arn:aws:events:us-east-1:1:rule/nightly",
                     "cron(30 2 * * ? *)", "ENABLED", (SM,))
NOW = datetime(2026, 4, 20, 12, tzinfo=UTC)


def at(day: int, h: int = 2, m: int = 30, s: int = 10) -> datetime:
    return datetime(2026, 3, day, h, m, s, tzinfo=UTC)


def ex(day: int, status: str = "SUCCEEDED", *, h: int = 2, m: int = 30,
       name: str | None = None, minutes: int = 40, sm: str = SM) -> JobExecution:
    start = at(day, h, m)
    n = name or f"E{day}-{h}{m}"
    return JobExecution(f"arn:aws:states:us-east-1:1:execution:batch:{n}", sm, n, status,
                        start, start + timedelta(minutes=minutes),
                        "States.TaskFailed" if status == "FAILED" else "")


def daily(**override: JobExecution | None) -> list[JobExecution]:
    """One successful execution a day; override["d<day>"] replaces (None drops) it."""
    out = []
    for d in range(1, 32):
        e = override.get(f"d{d}", ex(d))
        if e is not None:
            out.append(e)
    return out


def incident(ref: str, opened: datetime, resolved: datetime | None) -> Incident:
    return Incident("INC-1", "Job failed", "Batch job", "P3", None, ref, opened, resolved,
                    "Closed" if resolved else "Open", None, None, None)


def rule_event(name: str, when: datetime, rule: str = "nightly",
               request: dict[str, object] | None = None) -> AuditEvent:
    return AuditEvent(f"ev-{name}-{when:%d%H}", when, name, "events.amazonaws.com", "ops",
                      False, (("AWS::Events::Rule", rule),),
                      request_json=json.dumps(request) if request else "")


def build(history: list[JobExecution] | None = None, incidents: list[Incident] | None = None,
          *, api: list[JobExecution] | None = None, rules: list[ScheduledRule] | None = None,
          machines: list[StateMachine] | None = None, events: list[AuditEvent] | None = None,
          params: dict[str, str] | None = None) -> OP03Populations:
    history = history if history is not None else daily()
    log = AuditLog("EventSource=events.amazonaws.com", events or [], at(1, 0, 0, 0),
                   datetime(2026, 3, 31, 23, 59, tzinfo=UTC), datetime(2025, 1, 1, tzinfo=UTC))
    return OP03Populations(
        history=Sourced(history, replace(fake_evidence("E-1"), parameters=params if params
                                         is not None else {"started_from": "2026-03-01",
                                                           "started_to": "2026-04-19"})),
        api_executions=Sourced(api if api is not None else history,
                               replace(fake_evidence("E-2"), source_as_of=NOW)),
        rules=sourced(rules if rules is not None else [RULE], "E-3"),
        machines=sourced(machines if machines is not None else [MACHINE], "E-4"),
        changes=sourced(log, "E-5"),
        incidents=Sourced(incidents or [], replace(fake_evidence("E-6"), parameters={
            "opened_from": "2026-01-01", "opened_to": "2026-04-19"})),
        period=PERIOD, sla_days=1, extracted_at=NOW)


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: OP03Populations, ctx: RunContext, key: str) -> dict[str, AttributeResult]:
    ctl = OP03JobMonitoring()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B"])}


def ipe(p: OP03Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in OP03JobMonitoring().ipe_checks(p, ctx)}


# ------------------------------------------------------------------- population


def test_compliant(ctx: RunContext) -> None:
    p = build()
    assert len(p.runs) == 31 and all(r.succeeded for r in p.runs.values())
    r = results(p, ctx, "nightly 2026-03-05 02:30")
    assert (r["A"].result, r["B"].result) == (Result.PASS, Result.NA)
    assert all(x.result is IPEResult.PASS for x in ipe(p, ctx).values())


def test_runs_start_when_the_job_exists(ctx: RunContext) -> None:
    late = replace(MACHINE, created_at=at(20, 12))
    p = build(daily(**{f"d{d}": None for d in range(1, 21)}), machines=[late])
    assert min(r.due for r in p.runs.values()) == at(21, s=0)


def test_retry_in_start_window(ctx: RunContext) -> None:
    p = build([*daily(d5=None), ex(5, "FAILED", name="first"), ex(5, m=38, name="retry")])
    r = results(p, ctx, "nightly 2026-03-05 02:30")["A"]
    assert r.result is Result.PASS and "after 1 failed attempt" in r.comment


def test_ad_hoc_execution_is_its_own_run(ctx: RunContext) -> None:
    p = build([*daily(), ex(9, h=15, m=0, name="manual")])
    assert "batch ad hoc 2026-03-09 15:00" in p.runs
    d = ipe(p, ctx)["IPE-OP03-02"]
    assert d.result is IPEResult.PASS and [x.key for x in d.explained] == ["manual"]


# ------------------------------------------------------------------ attributes


def test_failure_without_incident(ctx: RunContext) -> None:
    r = results(build(daily(d5=ex(5, "FAILED"))), ctx, "nightly 2026-03-05 02:30")
    assert r["A"].result is Result.EXCEPTION and "no incident" in r["A"].comment
    assert r["B"].result is Result.NA


def test_failure_ticketed_and_rerun(ctx: RunContext) -> None:
    rerun = ex(5, h=6, m=0, name="rerun")
    p = build([*daily(d5=ex(5, "FAILED")), rerun],
              [incident("E5-230", at(5, 3), at(5, 7))])
    assert "batch ad hoc 2026-03-05 06:00" not in p.runs  # attached to the failed run
    assert p.runs["nightly 2026-03-05 02:30"].reruns == [rerun]
    r = results(p, ctx, "nightly 2026-03-05 02:30")
    assert (r["A"].result, r["B"].result) == (Result.PASS, Result.PASS)
    assert "within the SLA of 1 business day." in r["B"].comment
    d = ipe(p, ctx)["IPE-OP03-02"]
    assert d.result is IPEResult.PASS
    assert "Rerun of nightly 2026-03-05" in d.explained[0].explanation


def test_late_resolution(ctx: RunContext) -> None:
    # Friday 6 March failure, incident resolved Wednesday 11 March: 3 business days.
    p = build([*daily(d6=ex(6, "FAILED")), ex(11, h=10, m=0, name="rerun")],
              [incident("E6-230", at(6, 4), at(11, 11))])
    r = results(p, ctx, "nightly 2026-03-06 02:30")["B"]
    assert r.result is Result.EXCEPTION and "3 business days after" in r.comment
    assert "(SLA 1 business day)" in r.comment


def test_unresolved_incident(ctx: RunContext) -> None:
    p = build(daily(d6=ex(6, "TIMED_OUT")), [incident("E6-230", at(6, 4), None)])
    r = results(p, ctx, "nightly 2026-03-06 02:30")["B"]
    assert r.result is Result.EXCEPTION and "is not resolved" in r.comment


def test_missed_run_identified_by_job_name(ctx: RunContext) -> None:
    p = build([*daily(d7=None), ex(7, h=5, m=0, name="manual")],
              [incident("nightly", at(7, 3, 10), at(7, 6))])
    assert p.runs["nightly 2026-03-07 02:30"].status == "Missed"
    r = results(p, ctx, "nightly 2026-03-07 02:30")
    assert (r["A"].result, r["B"].result) == (Result.PASS, Result.PASS)
    assert "No execution of batch started" in r["A"].comment
    d = ipe(p, ctx)["IPE-OP03-02"]
    assert {x.side for x in d.explained} == {"Run due, no execution in the history",
                                             "Execution not matched to a due run"}


# ------------------------------------------------------------ disabled rules


def test_no_runs_expected_while_disabled(ctx: RunContext) -> None:
    events = [rule_event("DisableRule", at(10, 3, 0)), rule_event("EnableRule", at(12, 1, 0))]
    p = build(daily(d11=None), events=events)
    assert "nightly 2026-03-11 02:30" not in p.runs and len(p.runs) == 30
    c = ipe(p, ctx)["IPE-OP03-03"]
    assert c.result is IPEResult.PASS and len(c.explained) == 2
    assert "no runs expected while disabled" in c.explained[0].explanation


def test_disabled_spans_from_current_state() -> None:
    start, end = at(1, 0, 0, 0), at(31, 23, 59, 0)
    off = replace(RULE, state="DISABLED")
    assert disabled_spans(off, [], start, end) == ([(start, end)], True)
    spans, agrees = disabled_spans(off, [rule_event("DisableRule", at(20, 0))], start, end)
    assert spans == [(at(20, 0), end)] and agrees
    spans, agrees = disabled_spans(off, [rule_event("EnableRule", at(20, 0))], start, end)
    assert spans == [(start, at(20, 0))] and not agrees


def test_state_not_explained_is_an_ipe_exception(ctx: RunContext) -> None:
    p = build(rules=[replace(RULE, state="DISABLED")],
              events=[rule_event("EnableRule", at(20, 0))])
    c = ipe(p, ctx)["IPE-OP03-02"]
    assert "Rule state not explained by CloudTrail" in {x.side for x in c.unexplained}


# ------------------------------------------------------------------------- IPE


def test_ipe_history_vs_api(ctx: RunContext) -> None:
    hist = daily()
    api = [*hist[1:], replace(hist[2], status="FAILED"),
           ex(20, h=9, m=0, name="extra")]
    api = [e for e in api if e is not hist[2]]
    c = ipe(build(hist, api=api, params={}), ctx)["IPE-OP03-01"]
    assert {(x.key, x.side) for x in c.unexplained} == {
        ("History parameters", "Window not documented"),
        ("E1-230", "In the history, not in Step Functions"),
        ("extra", "In Step Functions, not in the history"),
        ("E3-230", "Field differs: status")}


def test_ipe_scope(ctx: RunContext) -> None:
    lam = "arn:aws:lambda:us-east-1:1:function:cache-warm"
    rate = ScheduledRule("hourly", "arn:r", "rate(1 hour)", "ENABLED", (SM,))
    p = build(rules=[replace(RULE, targets=(SM, lam)), rate])
    c = ipe(p, ctx)["IPE-OP03-02"]
    assert [x.side for x in c.explained] == ["Target is not a state machine"]
    assert [x.side for x in c.unexplained] == ["Schedule not evaluated"]


def test_ipe_rule_changes(ctx: RunContext) -> None:
    created = replace(MACHINE, created_at=at(2, 9, 0, 0))
    events = [rule_event("PutRule", at(2, 9, 5)), rule_event("PutRule", at(20, 9, 0)),
              rule_event("DeleteRule", at(21, 9, 0), rule="old-job")]
    c = ipe(build(daily(d1=None), machines=[created], events=events), ctx)["IPE-OP03-03"]
    assert [x.key for x in c.explained] == ["PutRule nightly 2026-03-02 09:05 UTC"]
    assert {x.key.split(" ")[0] for x in c.unexplained} == {"PutRule", "DeleteRule"}


# --------------------------------------------------------------------- adapters


def test_execution_history_rows() -> None:
    hdr = "execution_arn,state_machine_arn,name,status,start_date,stop_date,error,cause\n"
    (row,) = parse_rows((hdr + f"arn:x,{SM},n1,FAILED,2026-03-05T02:30:10Z,"
                         "2026-03-05T02:31:00Z,States.TaskFailed,\n").encode(),
                        JobExecutionRow, "h.csv")
    assert row.status == "FAILED" and row.cause is None
    assert row.start_date == at(5)


class StubTransport:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def read(self, service: str, operation: str, params: dict[str, object],
             allowed_errors: tuple[str, ...] = ()) -> RawResponse:
        self.calls.append(f"{service}:{operation} {','.join(map(str, params.values()))}"
                          .strip())
        body = {
            "ListRules": [{"Rules": [
                {"Name": "nightly", "Arn": "arn:r", "ScheduleExpression": "cron(30 2 * * ? *)",
                 "State": "ENABLED"},
                {"Name": "on-finding", "Arn": "arn:p", "EventPattern": "{}",
                 "State": "ENABLED"}]}],
            "ListTargetsByRule": [{"Targets": [{"Id": "t", "Arn": SM}]}],
            "ListStateMachines": [{"stateMachines": [
                {"stateMachineArn": SM, "name": "batch",
                 "creationDate": "2024-01-01T00:00:00Z"}]}],
            "ListExecutions": [{"executions": [
                {"executionArn": "arn:e", "stateMachineArn": SM, "name": "n1",
                 "status": "SUCCEEDED", "startDate": "2026-03-05T02:30:10Z",
                 "stopDate": "2026-03-05T03:10:00Z"}]}],
        }[operation]
        now = datetime.now(UTC)
        return RawResponse(json_bytes(body), f"{service}:{operation}", params, now, now, now)


def test_aws_jobs_adapter(tmp_path: Path) -> None:
    t = StubTransport()
    src = AwsJobs(t, EvidenceStore(tmp_path, "live"), "arn:test", "us-east-1")  # type: ignore[arg-type]
    rules = src.scheduled_rules().value
    assert t.calls == ["events:ListRules", "events:ListTargetsByRule nightly"]
    assert [(r.name, r.schedule, r.targets) for r in rules] == [
        ("nightly", "cron(30 2 * * ? *)", (SM,)), ("on-finding", None, ())]
    (m,) = src.state_machines().value
    (e,) = src.recent_executions([m.arn]).value
    assert e.succeeded and e.started_at == at(5)
    assert t.calls[-1] == f"stepfunctions:ListExecutions {SM}"


def test_schedule_change_rebuilt_from_cloudtrail(ctx: RunContext) -> None:
    # Created with its job on 2 March at 02:30; moved to 04:00 on 16 March.
    created = replace(MACHINE, created_at=at(2, 9, 0, 0))
    events = [rule_event("PutRule", at(2, 9, 5), request={"scheduleExpression":
                                                          "cron(30 2 * * ? *)"}),
              rule_event("PutRule", at(16, 12, 0), request={"scheduleExpression":
                                                            "cron(0 4 * * ? *)"})]
    hist = [ex(d) for d in range(3, 17)] + [ex(d, h=4, m=0) for d in range(17, 32)]
    p = build(hist, rules=[replace(RULE, schedule="cron(0 4 * * ? *)")],
              machines=[created], events=events)
    assert "nightly 2026-03-16 02:30" in p.runs and "nightly 2026-03-17 04:00" in p.runs
    assert all(r.succeeded for r in p.runs.values()) and len(p.runs) == 29
    c = ipe(p, ctx)["IPE-OP03-03"]
    assert c.result is IPEResult.PASS
    assert "changed from cron(30 2 * * ? *) to cron(0 4 * * ? *)" in c.explained[1].explanation


def test_schedule_change_with_unknown_prior(ctx: RunContext) -> None:
    events = [rule_event("PutRule", at(16, 12, 0), request={"scheduleExpression":
                                                            "cron(30 2 * * ? *)"})]
    c = ipe(build(events=events), ctx)["IPE-OP03-03"]
    assert [x.key for x in c.unexplained] == ["PutRule nightly 2026-03-16 12:00 UTC"]


def test_schedule_differs_from_last_change(ctx: RunContext) -> None:
    created = replace(MACHINE, created_at=at(2, 9, 0, 0))
    events = [rule_event("PutRule", at(2, 9, 5), request={"scheduleExpression":
                                                          "cron(0 4 * * ? *)"})]
    c = ipe(build(machines=[created], events=events), ctx)["IPE-OP03-02"]
    assert "Schedule not explained by CloudTrail" in {x.side for x in c.unexplained}


def test_target_update_to_same_job(ctx: RunContext) -> None:
    events = [rule_event("PutTargets", at(9, 12), request={"targets": [{"arn": SM}]}),
              rule_event("PutTargets", at(10, 12), request={"targets": [{"arn": "arn:other"}]})]
    c = ipe(build(events=events), ctx)["IPE-OP03-03"]
    assert [x.key for x in c.explained] == ["PutTargets nightly 2026-03-09 12:30 UTC"]
    assert [x.key for x in c.unexplained] == ["PutTargets nightly 2026-03-10 12:30 UTC"]
