"""AC-03 unit tests on small hand-built populations."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from itgc.adapters.aws_iam import _policy_doc
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    AuthorizationSnapshot,
    CredentialReport,
    CredentialStatus,
    DirectoryRole,
    DirectoryUser,
    Employee,
    Entitlements,
    IdentityLink,
    OrgMember,
    PrivilegedGrant,
    RootUseRecord,
)
from itgc.adapters.github import fixture_name
from itgc.config import RunConfig
from itgc.controls.ac03_privileged_access.control import (
    ROOT_KEY,
    AC03Populations,
    AC03PrivilegedAccess,
    trust_requires_mfa,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
ADMIN = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
READ = {"Statement": [{"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"}]}
MFA_TRUST = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"},
                            "Action": "sts:AssumeRole",
                            "Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}]}
NO_MFA_TRUST = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::1:root"},
                               "Action": "sts:AssumeRole"}]}
SERVICE_TRUST = {"Statement": [{"Effect": "Allow",
                                "Principal": {"Service": "lambda.amazonaws.com"},
                                "Action": "sts:AssumeRole"}]}


def at(y: int, m: int, d: int, h: int = 9) -> datetime:
    return datetime(y, m, d, h, tzinfo=UTC)


def cred(user: str, mfa: bool = True, key: bool = False,
         last: datetime | None = None) -> CredentialStatus:
    return CredentialStatus(user, f"arn:{user}", at(2020, 1, 1), True, last, mfa, key, None,
                            None, False, None, None)


def grant(name: str, ptype: str = "user", system: str = "AWS",
          approver: str | None = "cfo@x.example") -> PrivilegedGrant:
    return PrivilegedGrant(system, ptype, name, "needed", approver, date(2024, 1, 1))


def build(
    cfg: RunConfig,
    *,
    users: dict[str, dict[str, Any]] | None = None,  # name -> inline policy doc
    roles: dict[str, tuple[dict[str, Any], dict[str, Any]]] | None = None,  # (policy, trust)
    creds: list[CredentialStatus] | None = None,
    owners: list[str] = (),  # type: ignore[assignment]
    no_2fa: list[str] = (),  # type: ignore[assignment]
    register: list[PrivilegedGrant] | None = None,
    root_events: list[datetime] = (),  # type: ignore[assignment]
    root_log: list[RootUseRecord] = (),  # type: ignore[assignment]
    coverage: datetime = datetime(2025, 9, 1, tzinfo=UTC),
) -> AC03Populations:
    users = users if users is not None else {"admin": ADMIN, "reader": READ}
    roles = roles or {}
    creds = creds if creds is not None else [
        CredentialStatus("<root_account>", "arn:root", at(2019, 1, 1), None, None, True,
                         False, None, None, False, None, None),
        *[cred(u) for u in users]]
    snap = AuthorizationSnapshot(
        users={u: Entitlements("user", u, f"arn:{u}", None, inline_policies={"p": doc})
               for u, doc in users.items()},
        roles={r: Entitlements("role", r, f"arn:{r}", None, inline_policies={"p": pol})
               for r, (pol, _t) in roles.items()},
        groups={}, managed_policies={})
    members = [OrgMember(o, i, "User") for i, o in enumerate([*owners, "dev"])]
    period_start = datetime.combine(cfg.period.start, datetime.min.time(), tzinfo=UTC)
    return AC03Populations(
        users=sourced([DirectoryUser(u, u, f"arn:{u}", "/", at(2020, 1, 1)) for u in users],
                      "E-001"),
        roles=sourced([DirectoryRole(r, r, f"arn:{r}", "/", at(2020, 1, 1), "", trust)
                       for r, (_p, trust) in roles.items()], "E-002"),
        authz=sourced(snap, "E-003"),
        creds=sourced(CredentialReport(NOW, creds), "E-004"),
        members=sourced(members, "E-005"),
        owners=sourced([m for m in members if m.login in owners], "E-006"),
        no_2fa=sourced([m for m in members if m.login in no_2fa], "E-007"),
        root_activity=sourced(AuditLog(
            "Username=root",
            [AuditEvent(f"e{i}", t, "ConsoleLogin", "signin.amazonaws.com", "root", False)
             for i, t in enumerate(root_events)],
            period_start, NOW, coverage), "E-008"),
        register=sourced(register if register is not None else [grant("admin")], "E-009"),
        root_log=sourced(list(root_log), "E-010"),
        roster=sourced([Employee("E1", "Ann Admin", "admin@x.example", "IT", "Admin", None,
                                 date(2020, 1, 1), None, "Active")], "E-011"),
        idmap=sourced([IdentityLink("E1", "admin", "admin-gh")], "E-012"),
        period=cfg.period,
    )


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def test_one(p: AC03Populations, ctx: RunContext, key: str, attr: str) -> AttributeResult:
    rs = AC03PrivilegedAccess().test(Occurrence(key, key), p, ctx, [attr])
    assert len(rs) == 1, rs
    return rs[0]


test_one.__test__ = False  # type: ignore[attr-defined]


# ---------------------------------------------------------------- population


def test_population_derived_from_policies(demo_cfg: RunConfig) -> None:
    p = build(demo_cfg, owners=["boss-gh"],
              roles={"adminrole": (ADMIN, MFA_TRUST), "app": (READ, SERVICE_TRUST)})
    assert [x.key for x in p.privileged] == [
        "AWS user:admin", "AWS role:adminrole", ROOT_KEY, "GitHub owner:boss-gh"]


# ---------------------------------------------------------------- attribute A


def test_a_registered_and_independently_approved(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert test_one(build(demo_cfg), ctx, "AWS user:admin", "A").result is Result.PASS


def test_a_not_on_register(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = test_one(build(demo_cfg, register=[]), ctx, "AWS user:admin", "A")
    assert r.result is Result.EXCEPTION and "not on the privileged access register" in r.comment


def test_a_self_approved(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, register=[grant("admin", approver="ADMIN@x.example")])
    r = test_one(p, ctx, "AWS user:admin", "A")
    assert r.result is Result.EXCEPTION and "approved by the holder" in r.comment


def test_a_root_is_na(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert test_one(build(demo_cfg), ctx, ROOT_KEY, "A").result is Result.NA


def test_a_github_owner_matched_case_insensitively(demo_cfg: RunConfig,
                                                    ctx: RunContext) -> None:
    p = build(demo_cfg, owners=["Boss-GH"],
              register=[grant("boss-gh", ptype="owner", system="GitHub")])
    assert test_one(p, ctx, "GitHub owner:Boss-GH", "A").result is Result.PASS


# ---------------------------------------------------------------- attribute B


def test_b_user_without_mfa(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, creds=[cred("admin", mfa=False)])
    assert test_one(p, ctx, "AWS user:admin", "B").result is Result.EXCEPTION


@pytest.mark.parametrize(("trust", "expected"), [
    (MFA_TRUST, Result.PASS), (NO_MFA_TRUST, Result.EXCEPTION), (SERVICE_TRUST, Result.NA)])
def test_b_role_trust_policy(demo_cfg: RunConfig, ctx: RunContext, trust: dict[str, Any],
                             expected: Result) -> None:
    p = build(demo_cfg, roles={"r": (ADMIN, trust)})
    assert test_one(p, ctx, "AWS role:r", "B").result is expected


def test_b_github_owner_without_2fa(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, owners=["o1"], no_2fa=["o1"])
    assert test_one(p, ctx, "GitHub owner:o1", "B").result is Result.EXCEPTION


def test_b_root_mfa(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg)
    root = replace(p.creds.value.rows[0], mfa_active=False)
    p = replace(p, creds=sourced(CredentialReport(NOW, [root]), "E-004"))
    assert test_one(p, ctx, ROOT_KEY, "B").result is Result.EXCEPTION


def test_trust_bool_if_exists_counts() -> None:
    doc = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": "x"},
                          "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}}}]}
    assert trust_requires_mfa(doc)[0] == "required"


# ---------------------------------------------------------------- attributes C, D


def _root_results(p: AC03Populations, ctx: RunContext) -> list[AttributeResult]:
    return AC03PrivilegedAccess().test(Occurrence(ROOT_KEY, "root"), p, ctx, ["C"])


def test_c_no_root_use_passes(demo_cfg: RunConfig, ctx: RunContext) -> None:
    (r,) = _root_results(build(demo_cfg), ctx)
    assert r.result is Result.PASS


def test_c_logged_and_unlogged_days(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, root_events=[at(2026, 2, 10), at(2026, 2, 10, 10), at(2026, 7, 22)],
              root_log=[RootUseRecord(date(2026, 2, 10), "contact update", "T1",
                                      "cfo@x.example", date(2026, 2, 9))])
    rs = _root_results(p, ctx)
    assert [(r.sub_item, r.result) for r in rs] == [
        ("2026-02-10", Result.PASS), ("2026-07-22", Result.EXCEPTION)]


def test_c_root_detail_leads_with_count_and_conclusion(demo_cfg: RunConfig,
                                                       ctx: RunContext) -> None:
    """Found on a live run: the full event timeline came first, so the run summary showed
    hundreds of events before saying whether the day was logged."""
    p = build(demo_cfg, root_events=[at(2026, 7, 22, h) for h in range(8, 20)])
    (r,) = _root_results(p, ctx)
    head, _, timeline = r.comment.partition(" Events (UTC): ")
    assert head == ("Root used on 2026-07-22: 12 event(s), with no entry in the root usage "
                    "log: use not approved or documented.")
    assert timeline.count("ConsoleLogin") == 12


def test_c_root_use_outside_period_ignored(demo_cfg: RunConfig, ctx: RunContext) -> None:
    (r,) = _root_results(build(demo_cfg, root_events=[at(2026, 11, 1)]), ctx)
    assert r.result is Result.PASS


def test_c_credential_report_signin_without_cloudtrail(demo_cfg: RunConfig,
                                                       ctx: RunContext) -> None:
    p = build(demo_cfg)
    root = replace(p.creds.value.rows[0], password_last_used=at(2026, 5, 5))
    p = replace(p, creds=sourced(CredentialReport(NOW, [root]), "E-004"))
    (r,) = _root_results(p, ctx)
    assert r.result is Result.EXCEPTION and "CloudTrail evidence is incomplete" in r.comment


def test_d_root_access_key(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg)
    root = replace(p.creds.value.rows[0], access_key_1_active=True)
    p2 = replace(p, creds=sourced(CredentialReport(NOW, [root]), "E-004"))
    assert test_one(p, ctx, ROOT_KEY, "D").result is Result.PASS
    assert test_one(p2, ctx, ROOT_KEY, "D").result is Result.EXCEPTION
    assert test_one(p, ctx, "AWS user:admin", "D").result is Result.NA


# ---------------------------------------------------------------- IPE


def _ipe(p: AC03Populations, ctx: RunContext) -> dict[str, Any]:
    return {r.check_id: r for r in AC03PrivilegedAccess().ipe_checks(p, ctx)}


def test_ipe_clean(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in _ipe(build(demo_cfg), ctx).values())


def test_ipe_missing_policy_document(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg)
    snap = p.authz.value
    users = dict(snap.users)
    users["admin"] = replace(users["admin"], managed_policy_arns=("arn:missing",),
                             groups=("ghost",))
    p = replace(p, authz=sourced(replace(snap, users=users), "E-003"))
    r = _ipe(p, ctx)["IPE-AC03-03"]
    assert {d.side for d in r.unexplained} == {
        "Attached policy has no document", "Group membership without group detail"}


def test_ipe_owner_not_a_member(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg)
    p = replace(p, owners=sourced([OrgMember("ghost", 99, "User")], "E-006"))
    r = _ipe(p, ctx)["IPE-AC03-04"]
    assert [d.key for d in r.unexplained] == ["ghost"]


def test_ipe_owner_without_2fa_is_not_a_duplicate(demo_cfg: RunConfig,
                                                 ctx: RunContext) -> None:
    """Found on a live run: an owner on the 2FA-disabled list was reported as a duplicate
    row, raising an IPE exception for what is a deviation under attribute B."""
    p = build(demo_cfg, owners=["octo"], no_2fa=["octo"])
    r = _ipe(p, ctx)["IPE-AC03-04"]
    assert r.result is IPEResult.PASS and not r.differences
    assert r.count_a == len(p.owners.value) and r.count_b == len(p.members.value)


def test_ipe_repeated_owner_row_is_still_a_duplicate(demo_cfg: RunConfig,
                                                     ctx: RunContext) -> None:
    p = build(demo_cfg, owners=["octo"])
    p = replace(p, owners=sourced([*p.owners.value, p.owners.value[0]], "E-006"))
    r = _ipe(p, ctx)["IPE-AC03-04"]
    assert [d.side.startswith("Duplicate") for d in r.unexplained] == [True]


def test_ipe_root_log_coverage(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, coverage=NOW - timedelta(days=90))
    assert _ipe(p, ctx)["IPE-AC03-05"].result is IPEResult.EXCEPTION


# ---------------------------------------------------------------- adapters


def test_fixture_name_mapping() -> None:
    assert fixture_name("/orgs/acme/members", {"role": "all"}) == "orgs_members.json"
    assert fixture_name("/orgs/acme/members", {"role": "admin"}) == "orgs_members_role_admin.json"
    assert (fixture_name("/orgs/acme/members", {"filter": "2fa_disabled"})
            == "orgs_members_filter_2fa_disabled.json")


def test_policy_doc_decodes_url_encoded_json() -> None:
    assert _policy_doc('%7B%22Version%22%3A%222012-10-17%22%7D') == {"Version": "2012-10-17"}
    assert _policy_doc({"a": 1}) == {"a": 1}
    assert _policy_doc(None) == {}
