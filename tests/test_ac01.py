"""AC-01 unit tests on small hand-built populations (one behaviour per test)."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path

import pytest

from itgc.adapters.capabilities import (
    AuthorizationSnapshot,
    CredentialReport,
    CredentialStatus,
    DirectoryRole,
    DirectoryUser,
    Employee,
    Entitlements,
    IdentityLink,
    ReviewHeader,
    ReviewLine,
)
from itgc.config import RunConfig
from itgc.controls._shared.iam import admin_sources, grants_full_admin
from itgc.controls.ac01_user_access_review.control import AC01Populations, AC01UserAccessReview
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult
from tests.conftest import sourced

D = date
NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
EXTRACT = D(2026, 10, 5)
ADMIN = {"Version": "2012-10-17",
         "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def dt(y: int, m: int, d: int) -> datetime:
    return datetime(y, m, d, 9, tzinfo=UTC)


def emp(eid: str, name: str, term: date | None = None) -> Employee:
    return Employee(eid, name.title(), f"{name}@x.example", "IT", "Eng", None, D(2020, 1, 1),
                    term, "Terminated" if term else "Active")


def user(name: str, created: datetime = dt(2024, 1, 1), path: str = "/") -> DirectoryUser:
    return DirectoryUser(name, f"AIDA{name}", f"arn:aws:iam::1:user{path}{name}", path, created)


def cred(u: DirectoryUser) -> CredentialStatus:
    return CredentialStatus(u.name, u.arn, u.created, True, None, True, False, None, None,
                            False, None, None)


def line(principal: str, reviewer: str = "boss", decision: str = "Retain",
         removal: date | None = None, ticket: str | None = None, ptype: str = "user",
         owner: str | None = None, decided: date = D(2026, 10, 7)) -> ReviewLine:
    return ReviewLine("R4", principal, ptype,  # type: ignore[arg-type]
                      f"{owner}@x.example" if owner else f"{principal}@x.example",
                      f"{reviewer}@x.example", decision, decided, ticket,  # type: ignore[arg-type]
                      removal, None)


def header(signoff: date | None = D(2026, 10, 21), count: int = 3) -> ReviewHeader:
    return ReviewHeader("R4", "Q4", D(2026, 9, 30), EXTRACT, count, "boss@x.example", signoff,
                        "boss@x.example")


def pops(
    users: list[DirectoryUser] | None = None,
    roles: list[DirectoryRole] | None = None,
    employees: list[Employee] | None = None,
    links: list[IdentityLink] | None = None,
    lines: list[ReviewLine] | None = None,
    hdr: ReviewHeader | None = None,
) -> AC01Populations:
    users = users if users is not None else [user("alice"), user("boss")]
    roles = roles or []
    employees = employees if employees is not None else [emp("E1", "alice"), emp("E2", "boss")]
    links = links if links is not None else [IdentityLink("E1", "alice", None),
                                             IdentityLink("E2", "boss", None)]
    lines = lines if lines is not None else [line("alice"), line("boss", reviewer="cfo")]
    snap = AuthorizationSnapshot(
        users={u.name: Entitlements("user", u.name, u.arn, u.created) for u in users},
        roles={r.name: Entitlements("role", r.name, r.arn, r.created) for r in roles},
        groups={}, managed_policies={})
    return AC01Populations(
        users=sourced(users, "E-001"), roles=sourced(roles, "E-002"),
        authz=sourced(snap, "E-003"),
        creds=sourced(CredentialReport(NOW, [cred(u) for u in users]), "E-004"),
        roster=sourced([*employees, emp("E9", "cfo")], "E-005"),
        idmap=sourced(links, "E-006"),
        headers=sourced([hdr or header(count=len(lines))], "E-007"),
        lines=sourced(lines, "E-008"),
    )


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def run_attr(p: AC01Populations, ctx: RunContext, attr: str) -> list:
    return AC01UserAccessReview().test(Occurrence("R4", "Q4"), p, ctx, [attr])


# ------------------------------------------------------------------ attribute A


@pytest.mark.parametrize(("signoff", "expected"), [
    (D(2026, 10, 30), Result.PASS),        # day 30: on the boundary
    (D(2026, 10, 31), Result.EXCEPTION),   # day 31
    (D(2026, 9, 29), Result.EXCEPTION),    # before the quarter ended
    (None, Result.EXCEPTION),
])
def test_attribute_a_timeliness(ctx: RunContext, signoff: date | None, expected: Result) -> None:
    (r,) = run_attr(pops(hdr=header(signoff=signoff, count=2)), ctx, "A")
    assert r.result is expected


# ------------------------------------------------------------------ attribute B


def test_attribute_b_pass_when_independent(ctx: RunContext) -> None:
    (r,) = run_attr(pops(), ctx, "B")
    assert r.result is Result.PASS
    assert "All 2 line item(s)" in r.comment


def test_attribute_b_not_applicable_to_an_empty_listing(ctx: RunContext) -> None:
    """Found on a live sandbox run: a review with no line items passed B with nothing
    compared ("All 0 line item(s) compared ... reviewer(s)  active")."""
    (r,) = run_attr(pops(lines=[]), ctx, "B")
    assert r.result is Result.NA
    assert "no line items" in r.comment and "IPE-AC01-05" in r.comment


def test_attribute_b_self_review(ctx: RunContext) -> None:
    p = pops(lines=[line("alice"), line("boss", reviewer="boss")])
    (r,) = run_attr(p, ctx, "B")
    assert r.result is Result.EXCEPTION and r.sub_item == "boss"
    assert "own access" in r.comment


def test_attribute_b_owner_reviews_owned_role(ctx: RunContext) -> None:
    role = DirectoryRole("app", "AROA1", "arn:aws:iam::1:role/app", "/", dt(2024, 1, 1))
    p = pops(roles=[role], lines=[line("alice"), line("app", ptype="role", owner="boss")])
    (r,) = run_attr(p, ctx, "B")
    assert r.result is Result.EXCEPTION and r.sub_item == "app"


def test_attribute_b_reviewer_terminated(ctx: RunContext) -> None:
    p = pops(employees=[emp("E1", "alice"), emp("E2", "boss", term=D(2026, 10, 1))],
             lines=[line("alice")])
    (r,) = run_attr(p, ctx, "B")
    assert r.result is Result.EXCEPTION and "terminated" in r.comment


def test_attribute_b_reviewer_not_in_roster(ctx: RunContext) -> None:
    (r,) = run_attr(pops(lines=[line("alice", reviewer="stranger")]), ctx, "B")
    assert r.result is Result.EXCEPTION and "not found in the HR roster" in r.comment


# ------------------------------------------------------------------ attribute C


def test_attribute_c_na_without_revokes(ctx: RunContext) -> None:
    (r,) = run_attr(pops(), ctx, "C")
    assert r.result is Result.NA


def test_attribute_c_pass(ctx: RunContext) -> None:
    p = pops(users=[user("boss")],
             lines=[line("alice", decision="Revoke", removal=D(2026, 10, 9), ticket="T1"),
                    line("boss", reviewer="cfo")])
    (r,) = run_attr(p, ctx, "C")
    assert r.result is Result.PASS, r.comment
    assert "2 business day(s)" in r.comment


def test_attribute_c_late_removal(ctx: RunContext) -> None:
    # 2026-10-07 (Wed) -> 2026-10-15 (Thu) = 6 business days; SLA 5.
    p = pops(users=[user("boss")],
             lines=[line("alice", decision="Revoke", removal=D(2026, 10, 15), ticket="T1")])
    (r,) = run_attr(p, ctx, "C")
    assert r.result is Result.EXCEPTION and "6 business days" in r.comment


def test_attribute_c_reperformance_catches_access_still_present(ctx: RunContext) -> None:
    p = pops(lines=[line("alice", decision="Revoke", removal=D(2026, 10, 8), ticket="T1")])
    (r,) = run_attr(p, ctx, "C")
    assert r.result is Result.EXCEPTION
    assert "still exists in IAM" in r.comment


def test_attribute_c_no_ticket_no_removal(ctx: RunContext) -> None:
    (r,) = run_attr(pops(lines=[line("alice", decision="Revoke")]), ctx, "C")
    assert r.result is Result.EXCEPTION
    assert "no removal ticket" in r.comment and "no removal date" in r.comment


# ------------------------------------------------------------------ IPE


def _ipe(p: AC01Populations, ctx: RunContext) -> dict[str, IPEResult]:
    return {r.check_id: r for r in AC01UserAccessReview().ipe_checks(p, ctx)}  # type: ignore[misc]


def test_ipe_listing_omission_is_exception(ctx: RunContext) -> None:
    p = pops(users=[user("alice"), user("boss"), user("carol")],
             links=[IdentityLink("E1", "alice", None), IdentityLink("E2", "boss", None),
                    IdentityLink("E3", "carol", None)],
             employees=[emp("E1", "alice"), emp("E2", "boss"), emp("E3", "carol")])
    r = _ipe(p, ctx)["IPE-AC01-05/R4"]
    assert r.result is IPEResult.EXCEPTION
    assert [d.key for d in r.unexplained] == ["user:carol"]


def test_ipe_listing_ignores_principals_created_after_extract(ctx: RunContext) -> None:
    p = pops(users=[user("alice"), user("boss"), user("newbie", created=dt(2026, 11, 2))],
             links=[IdentityLink("E1", "alice", None), IdentityLink("E2", "boss", None),
                    IdentityLink("E3", "newbie", None)],
             employees=[emp("E1", "alice"), emp("E2", "boss"), emp("E3", "newbie")])
    assert _ipe(p, ctx)["IPE-AC01-05/R4"].result is IPEResult.PASS


def test_ipe_listing_explains_removed_terminated_user(ctx: RunContext) -> None:
    # alice is in the listing but deleted since; HR shows her terminated.
    p = pops(users=[user("boss")],
             employees=[emp("E1", "alice", term=D(2026, 10, 20)), emp("E2", "boss")])
    r = _ipe(p, ctx)["IPE-AC01-05/R4"]
    assert r.result is IPEResult.PASS
    assert [d.key for d in r.explained] == ["user:alice"]
    assert "terminated 2026-10-20" in r.explained[0].explanation


def test_ipe_listing_unexplained_ghost_entry(ctx: RunContext) -> None:
    p = pops(lines=[line("alice"), line("boss", reviewer="cfo"), line("ghost")])
    r = _ipe(p, ctx)["IPE-AC01-05/R4"]
    assert [d.key for d in r.unexplained] == ["user:ghost"]


def test_ipe_header_count_must_foot(ctx: RunContext) -> None:
    p = pops(hdr=header(count=5))
    assert _ipe(p, ctx)["IPE-AC01-04/R4"].result is IPEResult.EXCEPTION


def test_ipe_unmapped_human_user(ctx: RunContext) -> None:
    p = pops(links=[IdentityLink("E2", "boss", None)])
    r = _ipe(p, ctx)["IPE-AC01-06"]
    assert [d.key for d in r.unexplained] == ["alice"]


def test_ipe_service_users_need_no_mapping(ctx: RunContext) -> None:
    p = pops(users=[user("alice"), user("boss"), user("svc-x", path="/service/")])
    assert _ipe(p, ctx)["IPE-AC01-06"].result is IPEResult.PASS


def test_ipe_credential_report_timing_difference_is_explained(ctx: RunContext) -> None:
    late = user("late", created=datetime(2026, 12, 19, 15, 45, tzinfo=UTC))
    p = pops()
    p = replace(p, users=sourced([*p.users.value, late], "E-001"))
    r = _ipe(p, ctx)["IPE-AC01-01"]
    assert r.result is IPEResult.PASS
    assert "Timing" in r.explained[0].explanation


# ------------------------------------------------------------------ IAM analysis


def test_admin_detection_inline_and_group() -> None:
    snap = AuthorizationSnapshot(
        users={
            "inline": Entitlements("user", "inline", "a", None, inline_policies={"p": ADMIN}),
            "grp": Entitlements("user", "grp", "b", None, groups=("Admins",)),
            "plain": Entitlements("user", "plain", "c", None),
        },
        roles={},
        groups={"Admins": Entitlements("group", "Admins", "g", None,
                                       managed_policy_arns=("arn:admin",))},
        managed_policies={"arn:admin": {"name": "AdministratorAccess", "document": ADMIN}},
    )
    assert admin_sources(snap, "user", "inline") == ["p (inline)"]
    assert admin_sources(snap, "user", "grp") == ["AdministratorAccess (via Admins)"]
    assert admin_sources(snap, "user", "plain") == []


def test_conditional_wildcard_not_treated_as_admin() -> None:
    doc = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*",
                          "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}
    assert not grants_full_admin(doc)
    assert grants_full_admin({"Statement": {"Effect": "Allow", "Action": ["*"],
                                            "Resource": ["*"]}})


@pytest.mark.parametrize(("statement", "admin"), [
    ({"Effect": "Allow", "Action": "IAM:*", "Resource": "*"}, True),
    ({"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}, True),
    ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, False),
    ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket/*"}, False),
    ({"Effect": "Deny", "Action": "*", "Resource": "*"}, False),
])
def test_admin_equivalent_variants(statement: dict[str, object], admin: bool) -> None:
    assert grants_full_admin({"Statement": [statement]}) is admin
