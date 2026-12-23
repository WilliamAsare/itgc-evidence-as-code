"""AC-08 unit tests: rebuilding IAM at each extract date and comparing review listings."""

from __future__ import annotations

from datetime import UTC, date, datetime, timedelta
from pathlib import Path

import pytest

from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    DirectoryRole,
    DirectoryUser,
    ReviewHeader,
    ReviewLine,
)
from itgc.config import RunConfig
from itgc.controls.ac08_review_completeness.control import (
    AC08Populations,
    AC08ReviewCompleteness,
    Lifecycle,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
START = date(2025, 10, 1)
EXTRACT = date(2026, 4, 6)
OLD = datetime(2021, 1, 1, tzinfo=UTC)


def at(d: date, hour: int = 12) -> datetime:
    return datetime(d.year, d.month, d.day, hour, tzinfo=UTC)


def event(name: str, who: str, when: datetime, rtype: str = "AWS::IAM::User") -> AuditEvent:
    return AuditEvent(f"{name}-{who}", when, name, "iam.amazonaws.com", "admin", False,
                      ((rtype, who),))


def build(
    *,
    users: dict[str, datetime] | None = None,
    roles: dict[str, datetime] | None = None,
    events: list[AuditEvent] | None = None,
    listing: list[str] | None = None,
    stated: int | None = None,
    coverage: datetime = datetime(2025, 9, 1, tzinfo=UTC),
) -> AC08Populations:
    users = users if users is not None else {"alice": OLD, "bob": OLD}
    roles = roles if roles is not None else {"app": OLD}
    listing = listing if listing is not None else ["user:alice", "user:bob", "role:app"]
    us = [DirectoryUser(n, n, f"arn:{n}", "/", c) for n, c in users.items()]
    rs = [DirectoryRole(n, n, f"arn:{n}", "/", c) for n, c in roles.items()]
    rs.append(DirectoryRole("AWSServiceRoleForX", "x", "arn:x", "/aws-service-role/x/", OLD))
    hdr = ReviewHeader("UAR-Q2", "Q2", date(2026, 3, 31), EXTRACT,
                       len(listing) if stated is None else stated, "rev@x", date(2026, 4, 20),
                       "rev@x")
    lines = [ReviewLine("UAR-Q2", k.split(":")[1], k.split(":")[0],  # type: ignore[arg-type]
                        None, "rev@x", "Retain", EXTRACT + timedelta(days=3), None, None, None)
             for k in listing]
    log = AuditLog("EventSource=iam.amazonaws.com", events or [], at(START, 0), NOW, coverage)
    return AC08Populations(sourced(us, "E-001"), sourced(rs, "E-002"), sourced(log, "E-003"),
                           sourced([hdr], "E-004"), sourced(lines, "E-005"), START,
                           date(2026, 9, 30))


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: AC08Populations, ctx: RunContext) -> dict[str, list[AttributeResult]]:
    out: dict[str, list[AttributeResult]] = {}
    for r in AC08ReviewCompleteness().test(Occurrence("UAR-Q2", "Q2"), p, ctx, ["A", "B"]):
        out.setdefault(r.attribute_id, []).append(r)
    return out


def exceptions(p: AC08Populations, ctx: RunContext) -> set[tuple[str, str]]:
    return {(r.attribute_id, r.sub_item) for rs in results(p, ctx).values() for r in rs
            if r.result is Result.EXCEPTION}


@pytest.mark.parametrize(("created", "deleted", "status"), [
    (OLD, None, "yes"),
    (at(EXTRACT + timedelta(days=1)), None, "no"),
    (at(EXTRACT), None, "timing"),
    (None, at(EXTRACT - timedelta(days=1)), "no"),
    (None, at(EXTRACT), "timing"),
    (None, at(EXTRACT + timedelta(days=1)), "yes"),
])
def test_lifecycle_status(created: datetime | None, deleted: datetime | None,
                          status: str) -> None:
    assert Lifecycle("user:x", created, deleted, "src").status_on(EXTRACT) == status


def test_complete_listing_passes(ctx: RunContext) -> None:
    assert exceptions(build(), ctx) == set()


def test_service_linked_roles_are_out_of_scope(ctx: RunContext) -> None:
    assert "role:AWSServiceRoleForX" not in build().system_at(EXTRACT)


def test_account_missing_from_listing(ctx: RunContext) -> None:
    assert exceptions(build(listing=["user:alice", "role:app"]), ctx) == {("A", "user:bob")}


def test_account_deleted_after_extract_must_still_be_listed(ctx: RunContext) -> None:
    ev = [event("DeleteUser", "carol", at(EXTRACT + timedelta(days=10)))]
    p = build(events=ev)
    assert exceptions(p, ctx) == {("A", "user:carol")}


def test_stale_entry_deleted_before_extract(ctx: RunContext) -> None:
    ev = [event("DeleteUser", "carol", at(EXTRACT - timedelta(days=30)))]
    p = build(events=ev, listing=["user:alice", "user:bob", "role:app", "user:carol"])
    r = results(p, ctx)["B"][0]
    assert r.result is Result.EXCEPTION and r.sub_item == "user:carol"
    assert "deleted" in r.comment


def test_entry_created_after_extract(ctx: RunContext) -> None:
    p = build(users={"alice": OLD, "bob": OLD, "dan": at(EXTRACT + timedelta(days=5))},
              events=[event("CreateUser", "dan", at(EXTRACT + timedelta(days=5)))],
              listing=["user:alice", "user:bob", "role:app", "user:dan"])
    assert exceptions(p, ctx) == {("B", "user:dan")}


def test_unknown_entry(ctx: RunContext) -> None:
    p = build(listing=["user:alice", "user:bob", "role:app", "user:ghost"])
    r = results(p, ctx)["B"][0]
    assert r.sub_item == "user:ghost" and "no such principal" in r.comment


def test_created_on_extract_day_is_timing_either_way(ctx: RunContext) -> None:
    users = {"alice": OLD, "bob": OLD, "eve": at(EXTRACT, 9)}
    ev = [event("CreateUser", "eve", at(EXTRACT, 9))]
    assert exceptions(build(users=users, events=ev), ctx) == set()
    p = build(users=users, events=ev, listing=["user:alice", "user:bob", "role:app", "user:eve"])
    assert exceptions(p, ctx) == set()
    assert "timing" in results(build(users=users, events=ev), ctx)["A"][0].comment


def test_recreated_principal_uses_current_iam(ctx: RunContext) -> None:
    ev = [event("DeleteUser", "bob", at(date(2025, 12, 1))),
          event("CreateUser", "bob", at(EXTRACT + timedelta(days=3)))]
    p = build(users={"alice": OLD, "bob": at(EXTRACT + timedelta(days=3))}, events=ev,
              listing=["user:alice", "role:app"])
    assert exceptions(p, ctx) == set()


def test_deleted_role_rebuilt(ctx: RunContext) -> None:
    ev = [event("DeleteRole", "old-role", at(EXTRACT + timedelta(days=2)), "AWS::IAM::Role")]
    assert exceptions(build(events=ev), ctx) == {("A", "role:old-role")}


# ---------------------------------------------------------------- IPE


def ipe(p: AC08Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in AC08ReviewCompleteness().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_coverage_gap(ctx: RunContext) -> None:
    r = ipe(build(coverage=datetime(2026, 1, 1, tzinfo=UTC)), ctx)["IPE-AC08-01"]
    assert r.result is IPEResult.EXCEPTION and r.alternative_procedures


def test_ipe_user_created_without_event(ctx: RunContext) -> None:
    p = build(users={"alice": OLD, "bob": OLD, "dan": at(date(2026, 2, 1))},
              listing=["user:alice", "user:bob", "user:dan", "role:app"])
    r = ipe(p, ctx)["IPE-AC08-02"]
    assert [d.key for d in r.unexplained] == ["user:dan"]


def test_ipe_create_event_of_deleted_principal_is_explained(ctx: RunContext) -> None:
    ev = [event("CreateUser", "tmp", at(date(2026, 1, 5))),
          event("DeleteUser", "tmp", at(date(2026, 2, 20)))]
    r = ipe(build(events=ev), ctx)["IPE-AC08-02"]
    assert r.result is IPEResult.PASS and len(r.explained) == 1


def test_ipe_creation_events_expected_only_within_cloudtrail_history(ctx: RunContext) -> None:
    """Found on a live sandbox run: principals created before CloudTrail's history began
    were each reported as an IPE exception, duplicating IPE-AC08-01's coverage gap."""
    p = build(users={"alice": OLD, "bob": OLD, "dan": at(date(2025, 12, 1))},
              listing=["user:alice", "user:bob", "user:dan", "role:app"],
              coverage=datetime(2026, 1, 1, tzinfo=UTC))
    r = ipe(p, ctx)
    assert r["IPE-AC08-01"].result is IPEResult.EXCEPTION
    assert r["IPE-AC08-02"].result is IPEResult.PASS


def test_principal_named_by_arn_and_unique_id(ctx: RunContext) -> None:
    """Live CloudTrail lists a principal as name, ARN and unique ID (AROA...) in any order."""
    def live(name: str, who: str, when: datetime) -> AuditEvent:
        return AuditEvent(f"{name}-{who}", when, name, "iam.amazonaws.com", "admin", False,
                          (("AWS::IAM::Role", "AROASDA4RM4OZW54WBYDO"),
                           ("AWS::IAM::Role", f"arn:aws:iam::111122223333:role/{who}"),
                           ("AWS::IAM::Role", who)),
                          request_json=f'{{"roleName": "{who}"}}')
    ev = [live("CreateRole", "tmp", at(date(2026, 1, 5))),
          live("DeleteRole", "tmp", at(date(2026, 5, 20)))]
    p = build(events=ev)
    r = ipe(p, ctx)["IPE-AC08-02"]
    assert r.result is IPEResult.PASS and [d.key for d in r.explained] == ["role:tmp"]
    assert ("A", "role:tmp") in exceptions(p, ctx)  # existed at extract, not listed


def test_ipe_header_count(ctx: RunContext) -> None:
    r = ipe(build(stated=4), ctx)["IPE-AC08-03/UAR-Q2"]
    assert r.result is IPEResult.EXCEPTION
