"""OP-04 unit tests: change grouping, ticket matching, attributes, IPE, CSV, CloudTrail."""

from __future__ import annotations

import json
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from itgc.adapters.aws_cloudtrail import parse_events
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    ChangeTicket,
    Employee,
    IdentityLink,
    ScheduledRule,
)
from itgc.adapters.csv_reports import ChangeTicketRow, parse_rows
from itgc.config import AuditPeriod, RunConfig
from itgc.controls.op04_job_scheduling_changes.control import (
    OP04JobSchedulingChanges,
    OP04Populations,
    group_changes,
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
RULE = ScheduledRule("nightly", "arn:r", "cron(0 4 * * ? *)", "ENABLED", (SM,))
MAKER, BOSS = "ops@x", "boss@x"


def at(day: int, h: int = 10, m: int = 0) -> datetime:
    return datetime(2026, 3, day, h, m, tzinfo=UTC)


def event(name: str, when: datetime, actor: str = "ops", rule: str = "nightly",
          request: dict[str, object] | None = None, read_only: bool = False) -> AuditEvent:
    return AuditEvent(f"{name}-{when:%d%H%M}-{actor}", when, name, "events.amazonaws.com",
                      actor, read_only, (("AWS::Events::Rule", rule),),
                      request_json=json.dumps(request) if request else "")


def ticket(tid: str, approved: datetime | None, approver: str | None = BOSS, *,
           created: datetime | None = None, rule: str | None = "nightly",
           status: str = "Closed") -> ChangeTicket:
    return ChangeTicket(tid, "Change the nightly schedule", "Normal", None, MAKER,
                        created or at(1), approver if approved else None, approved, status,
                        configuration_item=rule)


RESCHEDULE = event("PutRule", at(10), request={"name": "nightly",
                                               "scheduleExpression": "cron(0 4 * * ? *)"})


def build(events: list[AuditEvent] | None = None, tickets: list[ChangeTicket] | None = None,
          *, rules: list[ScheduledRule] | None = None, links: list[IdentityLink] | None = None,
          coverage: datetime = datetime(2025, 1, 1, tzinfo=UTC)) -> OP04Populations:
    log = AuditLog("EventSource=events.amazonaws.com",
                   events if events is not None else [RESCHEDULE],
                   at(1, 0), at(31, 23), coverage)
    roster = [Employee("E1", "Ops Engineer", MAKER, "IT", "Engineer", "E2", date(2020, 1, 1),
                       None, "Active"),
              Employee("E2", "IT Manager", BOSS, "IT", "Manager", None, date(2019, 1, 1),
                       None, "Active")]
    return OP04Populations(
        changes_log=sourced(log, "E-1"), rules=sourced(rules or [RULE], "E-2"),
        tickets=Sourced(tickets if tickets is not None else [ticket("CHG-1", at(9))],
                        replace(fake_evidence("E-3"), parameters={
                            "created_from": "2026-01-01", "created_to": "2026-04-30"})),
        idmap=sourced(links if links is not None else [IdentityLink("E1", "ops", None),
                                                        IdentityLink("E2", "boss", None)],
                      "E-4"),
        roster=sourced(roster, "E-5"), period=PERIOD)


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), at(31))


def results(p: OP04Populations, ctx: RunContext, key: str = "nightly 2026-03-10 10:00"
            ) -> dict[str, AttributeResult]:
    ctl = OP04JobSchedulingChanges()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B"])}


def ipe(p: OP04Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in OP04JobSchedulingChanges().ipe_checks(p, ctx)}


# ------------------------------------------------------------------- population


def test_grouping() -> None:
    events = [event("PutRule", at(5)), event("PutTargets", at(5, 10, 20)),
              event("DisableRule", at(5, 11, 0)),            # 40 minutes later: new change
              event("EnableRule", at(5, 11, 5), actor="boss"),  # someone else: new change
              event("ListRules", at(5, 11, 6), read_only=True),
              event("PutRule", at(5, 10, 5), rule="other")]
    changes = group_changes(events)
    assert [(c.key, c.actions) for c in changes] == [
        ("nightly 2026-03-05 10:00", "PutRule, PutTargets"),
        ("other 2026-03-05 10:05", "PutRule"),
        ("nightly 2026-03-05 11:00", "DisableRule"),
        ("nightly 2026-03-05 11:05", "EnableRule")]


def test_rule_named_from_request_when_no_resource() -> None:
    e = replace(event("DisableRule", at(5), request={"name": "nightly"}), resources=())
    assert group_changes([e])[0].rule == "nightly"


# ------------------------------------------------------------------ attributes


def test_approved_before_change_by_someone_else(ctx: RunContext) -> None:
    r = results(build(), ctx)
    assert (r["A"].result, r["B"].result) == (Result.PASS, Result.PASS)
    assert "CHG-1" in r["A"].comment and "Made by ops@x" in r["B"].comment


@pytest.mark.parametrize(("tickets", "text"), [
    ([], "no change ticket names nightly"),
    ([ticket("CHG-1", at(12), created=at(11))], "after the change"),
    ([ticket("CHG-1", None)], "is not approved"),
    ([ticket("CHG-1", at(9), rule="other")], "no change ticket"),
    ([ticket("CHG-1", at(9), status="Rejected")], "no change ticket"),
    ([ticket("CHG-1", at(9), created=at(10) - timedelta(days=120))], "no change ticket"),
])
def test_not_approved_before(ctx: RunContext, tickets: list[ChangeTicket], text: str) -> None:
    r = results(build(tickets=tickets), ctx)["A"]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_prefers_ticket_approved_before(ctx: RunContext) -> None:
    tickets = [ticket("CHG-2", at(12), created=at(11)), ticket("CHG-1", at(8))]
    assert "CHG-1" in results(build(tickets=tickets), ctx)["A"].comment


def test_self_approved(ctx: RunContext) -> None:
    r = results(build(tickets=[ticket("CHG-1", at(9), approver=MAKER)]), ctx)["B"]
    assert r.result is Result.EXCEPTION and "who made the change" in r.comment


def test_unmapped_maker(ctx: RunContext) -> None:
    p = build(links=[IdentityLink("E2", "boss", None)])
    r = results(p, ctx)["B"]
    assert r.result is Result.EXCEPTION and "not mapped" in r.comment
    c = ipe(p, ctx)["IPE-OP04-04"]
    assert [x.key for x in c.unexplained] == ["ops"]


# ------------------------------------------------------------------------- IPE


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


@pytest.mark.parametrize(("events", "rules", "side"), [
    ([event("PutRule", at(10), request={"scheduleExpression": "cron(0 5 * * ? *)"})], None,
     "Schedule differs from the last change"),
    ([event("DisableRule", at(10))], None, "State differs from the last change"),
    ([event("PutTargets", at(10), request={"targets": [{"arn": "arn:other"}]})], None,
     "Targets differ from the last change"),
    ([event("DeleteRule", at(10))], None, "Deleted rule still exists"),
    ([RESCHEDULE], [replace(RULE, name="renamed")], "Changed rule not found"),
])
def test_ipe_configuration(ctx: RunContext, events: list[AuditEvent],
                           rules: list[ScheduledRule] | None, side: str) -> None:
    c = ipe(build(events, rules=rules), ctx)["IPE-OP04-01"]
    assert [x.side for x in c.unexplained] == [side]


def test_ipe_configuration_deleted_rule(ctx: RunContext) -> None:
    c = ipe(build([event("DeleteRule", at(10), rule="gone")]), ctx)["IPE-OP04-01"]
    assert c.result is IPEResult.PASS


def test_ipe_coverage(ctx: RunContext) -> None:
    c = ipe(build(coverage=at(15)), ctx)["IPE-OP04-01"]
    assert [x.side for x in c.unexplained] == ["History does not cover the period"]


def test_ipe_tickets_without_change(ctx: RunContext) -> None:
    tickets = [ticket("CHG-1", at(9)), ticket("CHG-2", None, created=at(20), status="Cancelled"),
               ticket("CHG-3", at(21), created=at(20))]
    c = ipe(build(tickets=tickets), ctx)["IPE-OP04-03"]
    assert [x.key for x in c.explained] == ["CHG-2"]
    assert [x.key for x in c.unexplained] == ["CHG-3"]


# --------------------------------------------------------------------- adapters


def test_ticket_configuration_item_is_optional() -> None:
    hdr = ("ticket_id,summary,change_type,repository,requested_by_email,created_at,"
           "approved_by_email,approved_at,status")
    (row,) = parse_rows((hdr + "\nCHG-1,s,Normal,,a@x,2026-03-01T00:00:00Z,,,Open\n").encode(),
                        ChangeTicketRow, "t.csv")
    assert row.configuration_item is None
    (row,) = parse_rows((hdr + ",configuration_item\nCHG-1,s,Normal,,a@x,"
                         "2026-03-01T00:00:00Z,,,Open,nightly\n").encode(),
                        ChangeTicketRow, "t.csv")
    assert row.configuration_item == "nightly"


def test_cloudtrail_request_parameters() -> None:
    detail = json.dumps({"requestParameters": {"name": "nightly",
                                               "scheduleExpression": "cron(0 4 * * ? *)"}})
    raw = json_bytes([{"Events": [
        {"EventId": "1", "EventName": "PutRule", "EventTime": at(5), "Username": "ops",
         "ReadOnly": "false", "CloudTrailEvent": detail},
        {"EventId": "2", "EventName": "ListRules", "EventTime": at(5), "Username": "ops",
         "ReadOnly": "true", "CloudTrailEvent": "not json"}]}])
    put, listed = parse_events(raw, at(1), at(31))
    assert put.request["scheduleExpression"] == "cron(0 4 * * ? *)"
    assert listed.request == {}
