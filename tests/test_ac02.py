"""AC-02 unit tests on small hand-built populations."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    CredentialReport,
    CredentialStatus,
    DirectoryUser,
    Employee,
    HeadcountRollforward,
    IdentityLink,
    OrgMember,
)
from itgc.config import RunConfig
from itgc.controls.ac02_terminated_access.control import AC02Populations, AC02TerminatedAccess
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
TERM = date(2026, 3, 6)  # Friday
HISTORY = datetime(2025, 9, 1, tzinfo=UTC)


def at(d: date, h: int = 20) -> datetime:
    return datetime(d.year, d.month, d.day, h, tzinfo=UTC)


def emp(eid: str, term: date | None = None, hire: date = date(2020, 1, 1)) -> Employee:
    return Employee(eid, f"Person {eid}", f"{eid.lower()}@x.example", "IT", "Eng", None, hire,
                    term, "Terminated" if term else "Active")


def cred(name: str, password: bool = False, key: bool = False,
         key_used: datetime | None = None) -> CredentialStatus:
    return CredentialStatus(name, f"arn:{name}", at(date(2020, 1, 1)), password, None, True,
                            key, None, key_used, False, None, None)


def event(name: str, user: str, when: datetime, actor: str = "admin") -> AuditEvent:
    return AuditEvent(f"id-{name}-{user}-{when:%Y%m%d}", when, name, "iam.amazonaws.com",
                      actor, False, (("AWS::IAM::User", user),))


def log(events: list[AuditEvent], start: datetime, coverage: datetime = HISTORY) -> AuditLog:
    return AuditLog("q", events, start, NOW, coverage)


def build(
    *,
    current: list[str] = (),  # type: ignore[assignment]
    creds: list[CredentialStatus] | None = None,
    changes: list[AuditEvent] = (),  # type: ignore[assignment]
    activity: list[AuditEvent] = (),  # type: ignore[assignment]
    members: list[str] = (),  # type: ignore[assignment]
    links: list[IdentityLink] | None = None,
    employees: list[Employee] | None = None,
    rollforward: HeadcountRollforward | None = None,
    coverage: datetime = HISTORY,
    period_cfg: RunConfig,
) -> AC02Populations:
    employees = employees if employees is not None else [emp("E1", TERM), emp("E2")]
    links = links if links is not None else [IdentityLink("E1", "leaver", "leaver-gh")]
    creds = creds if creds is not None else [cred(n, password=True) for n in current]
    users = [DirectoryUser(n, n, f"arn:{n}", "/", at(date(2020, 1, 1))) for n in current]
    rf = rollforward or HeadcountRollforward(period_cfg.period.start, period_cfg.period.end,
                                             2, 0, 1, 1)
    return AC02Populations(
        roster=sourced(employees, "E-001"),
        headcount=sourced([rf], "E-002"),
        idmap=sourced(links, "E-003"),
        users=sourced(users, "E-004"),
        creds=sourced(CredentialReport(NOW, creds), "E-005"),
        members=sourced([OrgMember(m, i, "User") for i, m in enumerate(members)], "E-006"),
        iam_changes=sourced(log(list(changes),
                                at(period_cfg.period.start, 0), coverage), "E-007"),
        activity={"leaver": sourced(log(list(activity), at(TERM, 0), coverage), "E-008")},
        period=period_cfg.period,
    )


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: AC02Populations, ctx: RunContext, attr: str, emp_id: str = "E1"
            ) -> list[AttributeResult]:
    return AC02TerminatedAccess().test(Occurrence(emp_id, "x"), p, ctx, [attr])


# ---------------------------------------------------------------- population


def test_population_is_terminations_in_period(demo_cfg: RunConfig, ctx: RunContext) -> None:
    before = emp("E3", date(2025, 9, 30))
    after = emp("E4", date(2026, 10, 1))
    p = build(employees=[emp("E1", TERM), emp("E2"), before, after], period_cfg=demo_cfg)
    assert [o.key for o in AC02TerminatedAccess().occurrences(p, ctx)] == ["E1"]


# ---------------------------------------------------------------- attribute A


def test_a_deleted_user_and_removed_github_pass(demo_cfg: RunConfig, ctx: RunContext) -> None:
    rs = results(build(period_cfg=demo_cfg), ctx, "A")
    assert [(r.sub_item, r.result) for r in rs] == [
        ("IAM:leaver", Result.PASS), ("GitHub:leaver-gh", Result.PASS)]


def test_a_active_iam_user_is_exception(demo_cfg: RunConfig, ctx: RunContext) -> None:
    rs = results(build(current=["leaver"], period_cfg=demo_cfg), ctx, "A")
    assert rs[0].result is Result.EXCEPTION
    assert "console password enabled" in rs[0].comment


def test_a_disabled_user_passes(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(current=["leaver"], creds=[cred("leaver")], period_cfg=demo_cfg)
    assert results(p, ctx, "A")[0].result is Result.PASS


def test_a_github_member_is_exception(demo_cfg: RunConfig, ctx: RunContext) -> None:
    rs = results(build(members=["Leaver-GH"], period_cfg=demo_cfg), ctx, "A")
    assert rs[1].result is Result.EXCEPTION and rs[1].sub_item == "GitHub:leaver-gh"


def test_no_accounts_is_na(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(links=[], period_cfg=demo_cfg)
    for attr in "ABC":
        (r,) = results(p, ctx, attr)
        assert r.result is Result.NA


# ---------------------------------------------------------------- attribute B


@pytest.mark.parametrize(("removed", "expected"), [
    (TERM, Result.PASS),                       # same day
    (date(2026, 3, 9), Result.PASS),           # Fri -> Mon: 1 business day
    (date(2026, 3, 10), Result.EXCEPTION),     # 2 business days
    (date(2026, 3, 5), Result.PASS),           # removed in advance of last day
])
def test_b_removal_timeliness(demo_cfg: RunConfig, ctx: RunContext, removed: date,
                              expected: Result) -> None:
    p = build(changes=[event("DeleteUser", "leaver", at(removed))], period_cfg=demo_cfg)
    (r,) = results(p, ctx, "B")
    assert r.result is expected, r.comment


def test_b_disabled_user_uses_last_disabling_event(demo_cfg: RunConfig,
                                                   ctx: RunContext) -> None:
    p = build(current=["leaver"], creds=[cred("leaver")], period_cfg=demo_cfg,
              changes=[event("DeleteLoginProfile", "leaver", at(TERM)),
                       event("UpdateAccessKey", "leaver", at(date(2026, 3, 11)))])
    (r,) = results(p, ctx, "B")
    assert r.result is Result.EXCEPTION and "UpdateAccessKey" in r.comment


def test_b_still_active_is_exception(demo_cfg: RunConfig, ctx: RunContext) -> None:
    (r,) = results(build(current=["leaver"], period_cfg=demo_cfg), ctx, "B")
    assert r.result is Result.EXCEPTION and "not removed" in r.comment


def test_b_missing_removal_event_is_exception(demo_cfg: RunConfig, ctx: RunContext) -> None:
    (r,) = results(build(period_cfg=demo_cfg), ctx, "B")
    assert r.result is Result.EXCEPTION and "not evidenced" in r.comment


def test_b_missing_event_attributed_to_log_coverage(demo_cfg: RunConfig,
                                                    ctx: RunContext) -> None:
    p = build(coverage=NOW - timedelta(days=90), period_cfg=demo_cfg)
    (r,) = results(p, ctx, "B")
    assert "IPE-AC02-06" in r.comment


# ---------------------------------------------------------------- attribute C


def test_c_activity_on_termination_day_allowed(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(activity=[event("ListBuckets", "x", at(TERM, 23), actor="leaver")],
              period_cfg=demo_cfg)
    (r,) = results(p, ctx, "C")
    assert r.result is Result.PASS


def test_c_activity_after_termination(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(activity=[event("ListBuckets", "x", at(date(2026, 3, 8), 2), actor="leaver")],
              period_cfg=demo_cfg)
    (r,) = results(p, ctx, "C")
    assert r.result is Result.EXCEPTION and "2026-03-08 02:00 UTC iam:ListBuckets" in r.comment


def test_c_credential_report_use_after_termination(demo_cfg: RunConfig,
                                                   ctx: RunContext) -> None:
    p = build(current=["leaver"],
              creds=[cred("leaver", key=True, key_used=at(date(2026, 6, 1)))],
              period_cfg=demo_cfg)
    (r,) = results(p, ctx, "C")
    assert r.result is Result.EXCEPTION and "access key 1 last used 2026-06-01" in r.comment


# ---------------------------------------------------------------- IPE


def _ipe(p: AC02Populations, ctx: RunContext) -> dict[str, object]:
    return {r.check_id: r for r in AC02TerminatedAccess().ipe_checks(p, ctx)}


def test_ipe_clean(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(changes=[event("DeleteUser", "leaver", at(TERM))], period_cfg=demo_cfg)
    res = _ipe(p, ctx)
    assert all(r.result is IPEResult.PASS for r in res.values()), [  # type: ignore[attr-defined]
        (k, r.unexplained) for k, r in res.items() if r.unexplained]  # type: ignore[attr-defined]


def test_ipe_payroll_disagreement(demo_cfg: RunConfig, ctx: RunContext) -> None:
    rf = HeadcountRollforward(demo_cfg.period.start, demo_cfg.period.end, 2, 0, 2, 0)
    r = _ipe(build(rollforward=rf, period_cfg=demo_cfg), ctx)["IPE-AC02-01"]
    assert r.result is IPEResult.EXCEPTION  # type: ignore[attr-defined]
    assert {d.key for d in r.unexplained} == {"terminations", "closing_headcount"}  # type: ignore[attr-defined]


def test_ipe_rollforward_must_foot(demo_cfg: RunConfig, ctx: RunContext) -> None:
    rf = HeadcountRollforward(demo_cfg.period.start, demo_cfg.period.end, 2, 0, 1, 5)
    r = _ipe(build(rollforward=rf, period_cfg=demo_cfg), ctx)["IPE-AC02-01"]
    assert "roll-forward" in {d.key for d in r.unexplained}  # type: ignore[attr-defined]


def test_ipe_roster_status_inconsistent(demo_cfg: RunConfig, ctx: RunContext) -> None:
    bad = replace(emp("E2"), status="Terminated")
    r = _ipe(build(employees=[emp("E1", TERM), bad], period_cfg=demo_cfg), ctx)["IPE-AC02-02"]
    assert [d.key for d in r.unexplained] == ["E2"]  # type: ignore[attr-defined]


def test_ipe_unmapped_github_member(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = _ipe(build(members=["stranger"], period_cfg=demo_cfg), ctx)["IPE-AC02-05"]
    assert [d.key for d in r.unexplained] == ["stranger"]  # type: ignore[attr-defined]


def test_ipe_log_coverage_gap(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(coverage=NOW - timedelta(days=90), period_cfg=demo_cfg)
    r = _ipe(p, ctx)["IPE-AC02-06"]
    assert r.result is IPEResult.EXCEPTION  # type: ignore[attr-defined]
    assert len(r.unexplained) == 2  # type: ignore[attr-defined]  # IAM changes + activity
