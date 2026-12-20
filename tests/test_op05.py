"""OP-05 unit tests: scope, numbering, attributes, IPE, and the optional priority."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from itgc.adapters.capabilities import Incident
from itgc.adapters.csv_reports import IncidentRow, parse_rows
from itgc.config import AuditPeriod, IncidentPolicy, RunConfig
from itgc.controls.op05_incident_management.control import (
    OP05IncidentManagement,
    OP05Populations,
    numbering_gaps,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult, Sourced
from tests.conftest import fake_evidence

PERIOD = AuditPeriod.model_validate({"start": "2026-03-01", "end": "2026-03-31",
                                     "label": "Mar"})
POLICY = IncidentPolicy.model_validate({"financial_systems": ["ledger"],
                                        "other_systems": ["email"]})
EXTRACTED = datetime(2026, 4, 20, 12, tzinfo=UTC)


def at(day: int, h: int = 10, month: int = 3) -> datetime:
    return datetime(2026, month, day, h, tzinfo=UTC)


def inc(n: int, priority: str | None = "P3", *, opened: datetime | None = None,
        resolved: datetime | None = None, status: str = "Closed", system: str | None = "ledger",
        root: str | None = "cause", assignee: str | None = "ops@x") -> Incident:
    o = opened or at(2)
    return Incident(f"INC-{n}", "Journal import failed", "Application", priority, system, None,
                    o, resolved if resolved is not None or status != "Closed" else at(3),
                    status, root, "rep@x", assignee)


def build(incidents: list[Incident] | None = None, policy: IncidentPolicy = POLICY,
          params: dict[str, str] | None = None) -> OP05Populations:
    rows = incidents if incidents is not None else [inc(100), inc(101, "P1", resolved=at(2, 15))]
    return OP05Populations(
        incidents=Sourced(rows, replace(fake_evidence("E-1"), parameters=params or {
            "opened_from": "2026-01-01", "opened_to": "2026-04-19"})),
        period=PERIOD, policy=policy, extracted_at=EXTRACTED)


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), EXTRACTED)


def results(p: OP05Populations, ctx: RunContext, key: str) -> dict[str, AttributeResult]:
    ctl = OP05IncidentManagement()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B", "C"])}


def ipe(p: OP05Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in OP05IncidentManagement().ipe_checks(p, ctx)}


# ------------------------------------------------------------------- population


def test_scope() -> None:
    p = build([inc(1), inc(2, system="email"), inc(3, status="Cancelled"),
               inc(4, system="crm"), inc(5, opened=at(28, month=2))])
    assert list(p.in_population) == ["INC-1", "INC-4"]  # unclassified kept in
    everything = build([inc(1), inc(2, system="email")],
                       policy=IncidentPolicy.model_validate({}))
    assert list(everything.in_population) == ["INC-1", "INC-2"]


def test_numbering_gaps() -> None:
    assert numbering_gaps(["INC-0098", "INC-0101", "INC-0099", "PRB-7", "PRB-9"]) == [
        "INC-0100", "PRB-8"]
    assert numbering_gaps(["INC-1", "free-text"]) == []


# ------------------------------------------------------------------ attributes


def test_compliant(ctx: RunContext) -> None:
    r = results(build(), ctx, "INC-101")
    assert [r[a].result for a in "ABC"] == [Result.PASS] * 3
    r = results(build(), ctx, "INC-100")
    assert r["C"].result is Result.NA  # P3: no root cause required


@pytest.mark.parametrize(("incident", "attr", "text"), [
    (inc(100, None), "A", "No priority recorded"),
    (inc(100, assignee=None, system=None), "A", "No system, assignee recorded"),
    (inc(100, "P2", resolved=at(10)), "B", "6 business days (SLA 3 business days for P2)"),
    (inc(100, status="In Progress"), "B", "Still in progress at extraction"),
    (inc(100, "P1", resolved=at(2, 12), root=" "), "C", "no root cause documented"),
])
def test_exceptions(ctx: RunContext, incident: Incident, attr: str, text: str) -> None:
    r = results(build([incident]), ctx, "INC-100")[attr]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_open_within_sla_at_extraction(ctx: RunContext) -> None:
    p = replace(build([inc(100, "P4", status="Open")]), extracted_at=at(9))
    assert results(p, ctx, "INC-100")["B"].result is Result.PASS


def test_no_priority_has_no_sla(ctx: RunContext) -> None:
    r = results(build([inc(100, None)]), ctx, "INC-100")
    assert (r["B"].result, r["C"].result) == (Result.NA, Result.NA)


# ------------------------------------------------------------------------- IPE


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_numbering_gap(ctx: RunContext) -> None:
    c = ipe(build([inc(100), inc(102)]), ctx)["IPE-OP05-02"]
    assert [x.key for x in c.unexplained] == ["INC-101"]


def test_ipe_scope(ctx: RunContext) -> None:
    p = build([inc(100), inc(101, system="crm"), inc(102, status="Cancelled"),
               inc(103, system="email")])
    c = ipe(p, ctx)["IPE-OP05-03"]
    assert [x.key for x in c.unexplained] == ["INC-101"]
    assert [x.key for x in c.explained] == ["INC-102"]
    assert "1 not financial" in c.source_b


# --------------------------------------------------------------------- adapters


def test_priority_may_be_blank() -> None:
    hdr = ("incident_id,title,category,priority,system,related_ref,opened_at,resolved_at,"
           "status,root_cause,reported_by_email,assigned_to_email\n")
    (row,) = parse_rows((hdr + "INC-1,t,Application,,ledger,,2026-03-02T10:00:00Z,,Open,,,\n")
                        .encode(), IncidentRow, "i.csv")
    assert row.priority is None
    with pytest.raises(ValueError, match="priority"):
        parse_rows((hdr + "INC-1,t,Application,P9,ledger,,2026-03-02T10:00:00Z,,Open,,,\n")
                   .encode(), IncidentRow, "i.csv")
