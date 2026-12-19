"""CM-04 unit tests: population selection, retrospective approval, reason, IPE."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from itgc.adapters.capabilities import (
    ChangeTicket,
    Commit,
    Employee,
    IdentityLink,
    PullRequest,
    Review,
)
from itgc.adapters.csv_reports import ChangeTicketRow, ReportFormatError, parse_rows
from itgc.config import AuditPeriod, RunConfig
from itgc.controls.cm04_emergency_changes.control import (
    CM04EmergencyChanges,
    CM04Populations,
    RepoReviews,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

MERGED = datetime(2026, 3, 10, 14, 0, tzinfo=UTC)  # Tuesday
PERIOD = AuditPeriod.model_validate({"start": "2025-10-01", "end": "2026-09-30",
                                     "label": "FY2026"})


def ticket(tid: str = "CHG-1", ctype: str = "Emergency", *,
           approved: datetime | None = MERGED + timedelta(hours=20),
           approver: str | None = "lead@x.example", status: str = "Closed",
           reason: str | None = "Outage", created: datetime = MERGED - timedelta(hours=2)
           ) -> ChangeTicket:
    return ChangeTicket(tid, "fix", ctype, "app", "dev@x.example", created,
                        approver if approved else None, approved, status, reason)


def approve(who: str = "lead", at: datetime = MERGED - timedelta(hours=1)) -> Review:
    return Review(who, "APPROVED", at, "head1")


def build(tickets: list[ChangeTicket] | None = None, reviews: list[Review] | None = None,
          title: str = "CHG-1: fix", direct_push: str | None = None) -> CM04Populations:
    pr = PullRequest("app", 1, title, "", "dev", "fix/x", "head1", "main",
                     MERGED - timedelta(hours=3), MERGED, "merge1")
    commits = [Commit("app", "merge1", f"{title} (#1)", "dev", "web-flow", MERGED, 2)]
    assoc: dict[str, list[int]] = {}
    if direct_push is not None:
        commits.append(Commit("app", "push1abcdef", direct_push, "ops", "ops",
                              MERGED + timedelta(days=1), 1))
        assoc["push1abcdef"] = []
    repo = RepoReviews("app", sourced([pr], "E-1"), sourced(commits, "E-2"),
                       sourced(assoc, "E-3"), sourced({1: reviews or []}, "E-4"))
    roster = [Employee(e, e, f"{n}@x.example", "Eng", "Engineer", None, date(2020, 1, 1), None,
                       "Active") for e, n in (("E1", "dev"), ("E2", "lead"))]
    links = [IdentityLink("E1", None, "dev"), IdentityLink("E2", None, "lead"),
             IdentityLink("E1", None, "dev-alt")]
    return CM04Populations(
        repositories=sourced([], "E-0"), repos={"app": repo},
        tickets=Sourced(tickets if tickets is not None else [ticket()], replace(
            fake_evidence("E-5"), parameters={"created_from": "2025-07-01",
                                              "created_to": "2026-12-18"})),
        roster=sourced(roster, "E-6"), idmap=sourced(links, "E-7"), period=PERIOD,
        branch="main", sla_days=2)


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), datetime(2026, 12, 19, tzinfo=UTC))


def results(p: CM04Populations, ctx: RunContext, key: str = "app#1"
            ) -> dict[str, AttributeResult]:
    ctl = CM04EmergencyChanges()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B"])}


def keys(p: CM04Populations, ctx: RunContext) -> list[str]:
    return [o.key for o in CM04EmergencyChanges().occurrences(p, ctx)]


# ------------------------------------------------------------------ population


def test_normal_approved_change_is_excluded(ctx: RunContext) -> None:
    assert keys(build([ticket(ctype="Normal")], [approve()]), ctx) == []


@pytest.mark.parametrize(("reviews", "why"), [
    ([], "no reviews"),
    ([approve("dev-alt")], "approved by the author under another login"),
    ([approve(at=MERGED + timedelta(hours=1))], "approved after the merge"),
    ([approve(), Review("lead", "DISMISSED", MERGED - timedelta(minutes=5), "head1")],
     "approval dismissed"),
])
def test_unapproved_change_is_included(ctx: RunContext, reviews: list[Review], why: str) -> None:
    p = build([ticket(ctype="Normal")], reviews)
    assert keys(p, ctx) == ["app#1"], why
    assert p.basis(p.population[0]) == ["No approval before merge"]


def test_emergency_with_review_is_included(ctx: RunContext) -> None:
    p = build(reviews=[approve()])
    assert p.basis(p.population[0]) == ["Emergency ticket"]


def test_direct_push_is_included(ctx: RunContext) -> None:
    p = build([ticket(ctype="Normal")], [approve()], direct_push="Bump timeout")
    assert keys(p, ctx) == ["app@push1ab"]
    r = results(p, ctx, "app@push1ab")
    assert r["A"].result is r["B"].result is Result.EXCEPTION


# --------------------------------------------------------------- attribute A


def test_compliant_emergency(ctx: RunContext) -> None:
    r = results(build(), ctx)
    assert (r["A"].result, r["B"].result) == (Result.PASS, Result.PASS)
    assert "1 business day(s)" in r["A"].comment


@pytest.mark.parametrize(("t", "text"), [
    (ticket(approved=MERGED + timedelta(days=3)), "3 business days after deployment; SLA 2"),
    (ticket(approved=None), "no recorded approval"),
    (ticket(approver="dev@x.example"), "approved by the change author"),
    (ticket(status="Cancelled"), "status Cancelled"),
])
def test_retrospective_approval_exceptions(ctx: RunContext, t: ChangeTicket, text: str) -> None:
    r = results(build([t]), ctx)["A"]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_sla_counts_business_days(ctx: RunContext) -> None:
    friday = datetime(2026, 3, 13, 18, tzinfo=UTC)
    p = build([ticket(approved=friday + timedelta(days=4))])  # Tuesday: 2 business days
    p.repos["app"].pulls.value[0] = replace(p.repos["app"].pulls.value[0], merged_at=friday)
    p.repos["app"].commits.value[0] = replace(p.repos["app"].commits.value[0],
                                              committed_at=friday)
    assert results(p, ctx)["A"].result is Result.PASS


def test_approved_before_deployment_passes(ctx: RunContext) -> None:
    r = results(build([ticket(approved=MERGED - timedelta(hours=1))]), ctx)["A"]
    assert r.result is Result.PASS and "before deployment" in r.comment


def test_unknown_ticket(ctx: RunContext) -> None:
    r = results(build([], title="CHG-9: fix"), ctx)
    assert "CHG-9, not in the ticket export" in r["A"].comment
    assert r["B"].result is Result.EXCEPTION


# --------------------------------------------------------------- attribute B


@pytest.mark.parametrize(("t", "text"), [
    (ticket(reason=" "), "records no reason"),
    (ticket(ctype="Normal"), "classified Normal"),
])
def test_reason_exceptions(ctx: RunContext, t: ChangeTicket, text: str) -> None:
    r = results(build([t]), ctx)["B"]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_normal_ticket_approved_after_bypass_still_needs_reason(ctx: RunContext) -> None:
    r = results(build([ticket(ctype="Normal")]), ctx)
    assert (r["A"].result, r["B"].result) == (Result.PASS, Result.EXCEPTION)


# ----------------------------------------------------------------------- IPE


def ipe(p: CM04Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in CM04EmergencyChanges().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_emergency_ticket_without_change(ctx: RunContext) -> None:
    orphan = ticket("CHG-2", created=MERGED)
    withdrawn = ticket("CHG-3", status="Cancelled", approved=None, created=MERGED)
    r = ipe(build([ticket(), orphan, withdrawn]), ctx)["IPE-CM04-02"]
    assert [d.key for d in r.unexplained] == ["CHG-2"]
    assert [d.key for d in r.explained] == ["CHG-3"]


def test_ipe_emergency_ticket_created_before_period(ctx: RunContext) -> None:
    early = ticket(created=datetime(2025, 9, 28, tzinfo=UTC))
    r = ipe(build([early]), ctx)["IPE-CM04-02"]
    assert r.result is IPEResult.PASS and len(r.explained) == 1


def test_ipe_ticket_export_integrity(ctx: RunContext) -> None:
    r = ipe(build([ticket(), ticket()]), ctx)["IPE-CM04-03"]
    assert r.result is IPEResult.EXCEPTION


def test_emergency_reason_column_is_optional() -> None:
    hdr = ("ticket_id,summary,change_type,repository,requested_by_email,created_at,"
           "approved_by_email,approved_at,status")
    row = "CHG-1,s,Emergency,app,a@x,2026-01-01T10:00:00Z,,,Closed"
    (old,) = parse_rows(f"{hdr}\n{row}\n".encode(), ChangeTicketRow, "t.csv")
    assert old.emergency_reason is None
    (new,) = parse_rows(f"{hdr},emergency_reason\n{row},Outage\n".encode(), ChangeTicketRow,
                        "t.csv")
    assert new.emergency_reason == "Outage"
    with pytest.raises(ReportFormatError, match="optional"):
        parse_rows(f"{hdr.replace(',status', '')}\n".encode(), ChangeTicketRow, "t.csv")
