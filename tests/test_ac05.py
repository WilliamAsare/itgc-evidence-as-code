"""AC-05 unit tests on small hand-built populations, plus the ListAccessKeys adapter."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from itgc.adapters.aws_iam import AwsIamDirectory, LiveAwsTransport
from itgc.adapters.capabilities import (
    AccessKey,
    AuthorizationSnapshot,
    CredentialReport,
    CredentialStatus,
    DirectoryUser,
    Employee,
    Entitlements,
    IdentityLink,
)
from itgc.config import CredentialPolicy, RunConfig
from itgc.controls.ac05_service_accounts.control import (
    GENERIC,
    PROGRAMMATIC,
    SERVICE,
    AC05Populations,
    AC05ServiceAccounts,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
OWNER = "owner@x.example"


def cred(user: str, *, console: bool = False, k1: tuple[int, int | None] | None = (10, 1),
         k2: tuple[int, int | None] | None = None) -> CredentialStatus:
    """k = (days since rotation, days since last use or None for never)."""
    def ago(d: int | None) -> datetime | None:
        return None if d is None else NOW - timedelta(days=d)
    return CredentialStatus(
        user, f"arn:{user}", NOW - timedelta(days=900), console,
        NOW - timedelta(days=3) if console else None, False,
        k1 is not None, ago(k1[0]) if k1 else None, ago(k1[1]) if k1 else None,
        k2 is not None, ago(k2[0]) if k2 else None, ago(k2[1]) if k2 else None)


def build(
    *,
    users: dict[str, str] | None = None,  # name -> path
    creds: list[CredentialStatus] | None = None,
    tags: dict[str, dict[str, str]] | None = None,
    links: list[IdentityLink] | None = None,
    keys: dict[str, list[AccessKey]] | None = None,
    report_at: datetime = NOW,
) -> AC05Populations:
    users = users if users is not None else {"svc-app": "/service/"}
    creds = creds if creds is not None else [cred(u) for u in users]
    tags = tags if tags is not None else {u: {"owner": OWNER} for u in users}
    roster = [Employee("E1", "Owner Person", OWNER, "IT", "Engineer", None, date(2020, 1, 1),
                       None, "Active"),
              Employee("E2", "Gone Person", "gone@x.example", "IT", "Engineer", None,
                       date(2020, 1, 1), date(2026, 5, 1), "Terminated")]
    if keys is None:
        keys = {}
        for c in creds:
            ks = []
            for i, (on, rot) in enumerate([(c.access_key_1_active, c.access_key_1_last_rotated),
                                           (c.access_key_2_active, c.access_key_2_last_rotated)]):
                if on and rot:
                    ks.append(AccessKey(c.user, f"AKIA{i}", "Active", rot))
            keys[c.user] = ks
    snap = AuthorizationSnapshot(
        users={u: Entitlements("user", u, f"arn:{u}", None, tags=tags.get(u, {})) for u in users},
        roles={}, groups={}, managed_policies={})
    users_ev = replace(fake_evidence("E-001"), source_as_of=NOW)
    return AC05Populations(
        users=Sourced([DirectoryUser(u, u, f"arn:{u}", p, NOW - timedelta(days=900))
                       for u, p in users.items()], users_ev),
        roles=sourced([], "E-002"),
        authz=sourced(snap, "E-003"),
        creds=sourced(CredentialReport(report_at, creds), "E-004"),
        keys=sourced(keys, "E-005"),
        roster=sourced(roster, "E-006"),
        idmap=sourced(links or [], "E-007"),
        policy=CredentialPolicy.model_validate({}),
    )


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def run_attr(p: AC05Populations, ctx: RunContext, attr: str, user: str = "svc-app"
             ) -> list[AttributeResult]:
    return AC05ServiceAccounts().test(Occurrence(f"IAM user:{user}", user), p, ctx, [attr])


# ---------------------------------------------------------------- population


def test_classification() -> None:
    users = {"svc-app": "/service/", "shared-ops": "/", "alice": "/", "bob": "/"}
    creds = [cred("svc-app"), cred("shared-ops", console=True), cred("alice"),
             cred("bob", console=True)]
    links = [IdentityLink("E1", "alice", None), IdentityLink("E1", "bob", None)]
    p = build(users=users, creds=creds, links=links)
    assert [(a.name, a.category) for a in p.accounts] == [
        ("alice", PROGRAMMATIC), ("shared-ops", GENERIC), ("svc-app", SERVICE)]


# ---------------------------------------------------------------- attribute A


@pytest.mark.parametrize(("tag", "expected", "text"), [
    ({"owner": OWNER}, Result.PASS, "active"),
    ({}, Result.EXCEPTION, "no 'owner' tag"),
    ({"owner": "nobody@x.example"}, Result.EXCEPTION, "does not match"),
    ({"owner": "GONE@x.example"}, Result.EXCEPTION, "terminated on 2026-05-01"),
])
def test_owner(ctx: RunContext, tag: dict[str, str], expected: Result, text: str) -> None:
    (r,) = run_attr(build(tags={"svc-app": tag}), ctx, "A")
    assert r.result is expected and text in r.comment


def test_programmatic_user_owned_by_linked_employee(ctx: RunContext) -> None:
    p = build(users={"alice": "/"}, links=[IdentityLink("E1", "alice", None)], tags={})
    (r,) = run_attr(p, ctx, "A", "alice")
    assert r.result is Result.PASS


# ---------------------------------------------------------------- attributes B, C


@pytest.mark.parametrize(("k1", "b", "c"), [
    ((10, 1), Result.PASS, Result.PASS),
    ((91, 1), Result.EXCEPTION, Result.PASS),      # old but in use
    ((30, None), Result.PASS, Result.PASS),        # new, not yet used: 30 <= 45
    ((60, None), Result.PASS, Result.EXCEPTION),   # never used for 60 days
    ((80, 50), Result.PASS, Result.EXCEPTION),     # idle 50 days
])
def test_key_age_and_use(ctx: RunContext, k1: tuple[int, int | None], b: Result,
                         c: Result) -> None:
    p = build(creds=[cred("svc-app", k1=k1)])
    assert run_attr(p, ctx, "B")[0].result is b
    assert run_attr(p, ctx, "C")[0].result is c


def test_each_active_key_is_a_sub_item(ctx: RunContext) -> None:
    p = build(creds=[cred("svc-app", k1=(10, 1), k2=(200, 150))])
    rs = run_attr(p, ctx, "B")
    assert [(r.sub_item, r.result) for r in rs] == [
        ("key 1", Result.PASS), ("key 2", Result.EXCEPTION)]


def test_no_active_keys_is_na(ctx: RunContext) -> None:
    p = build(creds=[cred("svc-app", k1=None)])
    assert run_attr(p, ctx, "B")[0].result is Result.NA
    assert run_attr(p, ctx, "C")[0].result is Result.NA


# ---------------------------------------------------------------- attribute D


def test_console_password(ctx: RunContext) -> None:
    assert run_attr(build(), ctx, "D")[0].result is Result.PASS
    p = build(creds=[cred("svc-app", console=True)])
    assert run_attr(p, ctx, "D")[0].result is Result.EXCEPTION


# ---------------------------------------------------------------- IPE


def _ipe(p: AC05Populations, ctx: RunContext) -> dict[str, Any]:
    return {r.check_id: r for r in AC05ServiceAccounts().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in _ipe(build(), ctx).values())


def test_ipe_key_disagreement(ctx: RunContext) -> None:
    p = build(keys={"svc-app": []})
    r = _ipe(p, ctx)["IPE-AC05-03"]
    assert r.result is IPEResult.EXCEPTION
    assert {d.side for d in r.unexplained} == {"active disagrees", "created disagrees"}


def test_ipe_stale_credential_report(ctx: RunContext) -> None:
    p = build(report_at=NOW - timedelta(hours=5))
    assert _ipe(p, ctx)["IPE-AC05-04"].result is IPEResult.EXCEPTION


# ---------------------------------------------------------------- adapter


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield


def test_list_access_keys_live_bundled(aws_env: None, tmp_path: Path) -> None:
    iam = boto3.client("iam")
    iam.create_user(UserName="svc-a", Path="/service/")
    iam.create_user(UserName="svc-b", Path="/service/")
    key = iam.create_access_key(UserName="svc-a")["AccessKey"]["AccessKeyId"]
    d = AwsIamDirectory(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path, "live"))
    s = d.access_keys(["svc-b", "svc-a"])
    assert [k.key_id for k in s.value["svc-a"]] == [key] and s.value["svc-b"] == []
    assert s.evidence.raw_path == "evidence/aws/iam/ListAccessKeys.json"
    assert s.evidence.record_count == 1


def test_tags_parsed_from_authorization_details(aws_env: None, tmp_path: Path) -> None:
    iam = boto3.client("iam")
    iam.create_user(UserName="svc-a", Path="/service/",
                    Tags=[{"Key": "owner", "Value": OWNER}])
    d = AwsIamDirectory(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path, "live"))
    assert d.authorization_details().value.users["svc-a"].tags == {"owner": OWNER}
