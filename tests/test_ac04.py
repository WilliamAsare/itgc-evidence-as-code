"""AC-04 unit tests on small hand-built populations, plus the GitHub audit log adapter."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from itgc.adapters.capabilities import (
    AccessRequest,
    AuditEvent,
    AuditLog,
    DirectoryUser,
    Employee,
    IdentityLink,
    OrgMember,
)
from itgc.adapters.csv_reports import AccessRequestRow, parse_rows
from itgc.adapters.github import GitHubOrg, LiveGitHubTransport
from itgc.config import RunConfig
from itgc.controls.ac04_new_user_provisioning.control import (
    AC04NewUserProvisioning,
    AC04Populations,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
CREATED = datetime(2026, 3, 10, 14, 0, tzinfo=UTC)
COVER = datetime(2025, 9, 1, tzinfo=UTC)
START = datetime(2025, 10, 1, tzinfo=UTC)
NEW = "new@x.example"
MGR = "mgr@x.example"
OWNER = "owner@x.example"


def iam_ev(name: str, user: str, at: datetime, extra: tuple[tuple[str, str], ...] = ()
           ) -> AuditEvent:
    return AuditEvent(f"{name}-{user}-{at:%H%M%S}", at, name, "iam.amazonaws.com", "admin",
                      False, (*extra, ("AWS::IAM::User", user)))


def gh_ev(action: str, login: str, at: datetime) -> AuditEvent:
    return AuditEvent(f"{action}-{login}", at, action, "github.com", "owner-gh", False,
                      (("GitHub::User", login),))


def req(account: str = "newbie", *, system: str = "AWS", kind: str = "human",
        access: tuple[str, ...] = ("group:Eng",), approver: str | None = MGR,
        approved: datetime | None = CREATED - timedelta(days=1), status: str = "Fulfilled",
        rid: str = "AR-1") -> AccessRequest:
    return AccessRequest(rid, system, account, kind, NEW, access, CREATED - timedelta(days=3),
                         approver, approved, status)


def build(
    cfg: RunConfig,
    *,
    users: list[DirectoryUser] | None = None,
    iam: list[AuditEvent] | None = None,
    gh: list[AuditEvent] | None = None,
    members: list[str] = ("old-gh",),  # type: ignore[assignment]
    owners: list[str] = (),  # type: ignore[assignment]
    requests: list[AccessRequest] | None = None,
    iam_cover: datetime = COVER,
) -> AC04Populations:
    users = users if users is not None else [
        DirectoryUser("newbie", "U1", "arn:newbie", "/", CREATED)]
    iam = iam if iam is not None else [
        iam_ev("CreateUser", "newbie", CREATED),
        iam_ev("AddUserToGroup", "newbie", CREATED + timedelta(minutes=2),
               (("AWS::IAM::Group", "Eng"),))]
    gh = gh or []
    roster = [Employee("E1", "New Person", NEW, "Eng", "Engineer", "E2", date(2026, 3, 1), None,
                       "Active"),
              Employee("E2", "Manager", MGR, "Eng", "Manager", None, date(2020, 1, 1), None,
                       "Active")]
    t_ev = replace(fake_evidence("E-006"),
                   parameters={"created_from": "2025-07-01", "created_to": "2026-12-18"})
    return AC04Populations(
        users=sourced(users, "E-001"),
        iam_changes=sourced(AuditLog("EventSource=iam", iam, START, NOW, iam_cover), "E-002"),
        members=sourced([OrgMember(m, i, "User") for i, m in enumerate(members)], "E-003"),
        owners=sourced([OrgMember(m, i, "User") for i, m in enumerate(owners)], "E-004"),
        gh_audit=sourced(AuditLog("created:...", gh, START, NOW, COVER), "E-005"),
        requests=Sourced(requests if requests is not None else [req()], t_ev),
        roster=sourced(roster, "E-007"),
        idmap=sourced([IdentityLink("E1", "newbie", "new-gh")], "E-008"),
        period=cfg.period,
        authorized_approvers=[OWNER],
        grant_window=timedelta(days=7),
    )


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: AC04Populations, ctx: RunContext, key: str = "AWS user:newbie"
            ) -> dict[str, AttributeResult]:
    rs = AC04NewUserProvisioning().test(Occurrence(key, key), p, ctx, ["A", "B", "C", "D"])
    return {r.attribute_id: r for r in rs}


def outcome(p: AC04Populations, ctx: RunContext, key: str = "AWS user:newbie") -> str:
    return "".join(r.result.value[0] for r in results(p, ctx, key).values())


# ---------------------------------------------------------------- population


def test_population_union_of_listusers_and_cloudtrail(demo_cfg: RunConfig) -> None:
    old = DirectoryUser("veteran", "U0", "arn:v", "/", datetime(2020, 1, 1, tzinfo=UTC))
    gone = [iam_ev("CreateUser", "temp", CREATED), iam_ev("DeleteUser", "temp",
                                                           CREATED + timedelta(days=9))]
    p = build(demo_cfg, users=[old, DirectoryUser("newbie", "U1", "arn:n", "/", CREATED)],
              iam=[iam_ev("CreateUser", "newbie", CREATED), *gone],
              gh=[gh_ev("org.add_member", "New-GH", CREATED)], members=["New-GH"])
    assert [a.key for a in p.accounts] == [
        "AWS user:newbie", "AWS user:temp", "GitHub member:New-GH"]
    temp = p.by_key["AWS user:temp"]
    assert not temp.in_directory and temp.deleted_at == CREATED + timedelta(days=9)


def test_population_excludes_creations_outside_period(demo_cfg: RunConfig) -> None:
    late = datetime(2026, 10, 2, tzinfo=UTC)
    p = build(demo_cfg, users=[DirectoryUser("late", "U2", "arn:l", "/", late)],
              iam=[iam_ev("CreateUser", "late", late)])
    assert p.accounts == []


# ---------------------------------------------------------------- attributes


def test_clean_account_passes_everything(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert outcome(build(demo_cfg), ctx) == "PPPP"


def test_no_request(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = results(build(demo_cfg, requests=[]), ctx)
    assert [x.result for x in r.values()] == [Result.EXCEPTION, Result.EXCEPTION,
                                              Result.NA, Result.NA]
    assert "no request" in r["A"].comment and "group:Eng" in r["D"].comment


def test_only_rejected_request(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, requests=[req(status="Rejected", approver=None, approved=None)])
    assert "only rejected" in results(p, ctx)["A"].comment


def test_approved_after_creation(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, requests=[req(approved=CREATED + timedelta(minutes=1))])
    assert outcome(p, ctx) == "PEPP"


@pytest.mark.parametrize(("approver", "kind", "expected"), [
    (MGR, "human", "P"),             # line manager
    (OWNER, "human", "P"),           # system owner
    ("peer@x.example", "human", "E"),
    (NEW, "human", "E"),             # self-approval
    (MGR, "service", "E"),           # service accounts need a system owner
    (OWNER, "service", "P"),
    (OWNER, "external", "P"),
])
def test_approver_appropriateness(demo_cfg: RunConfig, ctx: RunContext, approver: str,
                                  kind: str, expected: str) -> None:
    p = build(demo_cfg, requests=[req(approver=approver, kind=kind)])
    assert results(p, ctx)["C"].result.value[0] == expected


def test_extra_access_granted_even_if_later_removed(demo_cfg: RunConfig,
                                                    ctx: RunContext) -> None:
    grp = (("AWS::IAM::Group", "Admins"),)
    iam = [iam_ev("CreateUser", "newbie", CREATED),
           iam_ev("AddUserToGroup", "newbie", CREATED + timedelta(minutes=2),
                  (("AWS::IAM::Group", "Eng"),)),
           iam_ev("AddUserToGroup", "newbie", CREATED + timedelta(minutes=3), grp),
           iam_ev("RemoveUserFromGroup", "newbie", CREATED + timedelta(days=20), grp)]
    r = results(build(demo_cfg, iam=iam), ctx)["D"]
    assert r.result is Result.EXCEPTION
    assert "group:Admins granted without approval" in r.comment and "later removed" in r.comment


def test_grants_after_window_are_not_provisioning(demo_cfg: RunConfig, ctx: RunContext) -> None:
    iam = [iam_ev("CreateUser", "newbie", CREATED),
           iam_ev("AttachUserPolicy", "newbie", CREATED + timedelta(days=30),
                  (("AWS::IAM::Policy", "arn:aws:iam::aws:policy/AdministratorAccess"),))]
    p = build(demo_cfg, iam=iam, requests=[req(access=())])
    assert p.granted(p.by_key["AWS user:newbie"]) == []
    assert results(p, ctx)["D"].result is Result.PASS


def test_github_owner_needs_owner_approval(demo_cfg: RunConfig, ctx: RunContext) -> None:
    gh = [gh_ev("org.add_member", "new-gh", CREATED)]
    base: dict[str, Any] = {"users": [], "iam": [], "gh": gh, "members": ["new-gh"]}
    member = build(demo_cfg, **base, requests=[req("new-gh", system="GitHub",
                                                   access=("role:member",))])
    owner = build(demo_cfg, **base, owners=["new-gh"],
                  requests=[req("new-gh", system="GitHub", access=("role:member",))])
    assert outcome(member, ctx, "GitHub member:new-gh") == "PPPP"
    assert results(owner, ctx, "GitHub member:new-gh")["D"].result is Result.EXCEPTION


# ---------------------------------------------------------------- IPE


def _ipe(p: AC04Populations, ctx: RunContext) -> dict[str, Any]:
    return {r.check_id: r for r in AC04NewUserProvisioning().ipe_checks(p, ctx)}


def test_ipe_clean(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in _ipe(build(demo_cfg), ctx).values())


def test_ipe_listusers_without_create_event(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = _ipe(build(demo_cfg, iam=[]), ctx)["IPE-AC04-01"]
    assert r.result is IPEResult.EXCEPTION
    assert r.unexplained[0].side == "Created per ListUsers, no CreateUser event"


def test_ipe_deleted_account_is_explained(demo_cfg: RunConfig, ctx: RunContext) -> None:
    iam = [iam_ev("CreateUser", "newbie", CREATED), iam_ev("CreateUser", "temp", CREATED),
           iam_ev("DeleteUser", "temp", CREATED + timedelta(days=1))]
    r = _ipe(build(demo_cfg, iam=iam), ctx)["IPE-AC04-01"]
    assert r.result is IPEResult.PASS and r.differences[0].explained


def test_ipe_coverage(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, iam_cover=NOW - timedelta(days=90))
    assert _ipe(p, ctx)["IPE-AC04-02"].result is IPEResult.EXCEPTION


def test_ipe_added_member_missing_from_member_list(demo_cfg: RunConfig, ctx: RunContext) -> None:
    gh = [gh_ev("org.add_member", "ghost", CREATED),
          gh_ev("org.add_member", "left", CREATED),
          gh_ev("org.remove_member", "left", CREATED + timedelta(days=3))]
    r = _ipe(build(demo_cfg, gh=gh), ctx)["IPE-AC04-04"]
    assert [d.key for d in r.unexplained] == ["ghost"]


# ---------------------------------------------------------------- adapters


def test_access_request_rows_split_entitlements() -> None:
    raw = (b"request_id,system,account_name,account_type,requested_for_email,access_requested,"
           b"requested_at,approved_by_email,approved_at,status\n"
           b"AR-1,AWS,u,human,a@x, group:A ; policy:B ;,2026-01-01T09:00:00Z,,,Open\n")
    (row,) = parse_rows(raw, AccessRequestRow, "r.csv")
    assert row.access_requested.split(";")[0].strip() == "group:A"


@respx.mock
def test_github_audit_log_parsed_and_coverage(monkeypatch: pytest.MonkeyPatch,
                                              tmp_path: Path) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    base = "https://api.github.com"
    respx.get(f"{base}/user").mock(return_value=httpx.Response(200, json={"login": "auditor"}))
    at = int(datetime(2026, 2, 10, 10, tzinfo=UTC).timestamp() * 1000)
    route = respx.get(f"{base}/orgs/acme/audit-log").mock(return_value=httpx.Response(200, json=[
        {"@timestamp": at, "action": "org.add_member", "actor": "boss", "user": "newbie",
         "_document_id": "d1"},
        {"@timestamp": at, "action": "repo.create", "actor": "boss", "_document_id": "d2"}]))
    org = GitHubOrg(LiveGitHubTransport(), EvidenceStore(tmp_path, "live"), "acme")
    s = org.org_audit_log(START, datetime(2026, 9, 30, 23, 59, 59, tzinfo=UTC))
    assert [(e.event_name, e.targets("GitHub::User")) for e in s.value.events] == [
        ("org.add_member", ["newbie"]), ("repo.create", [])]
    assert route.calls[0].request.url.params["phrase"] == "created:2025-10-01..2026-09-30"
    # A live year-long query reaches past GitHub's 180-day retention.
    assert not s.value.covers_query
