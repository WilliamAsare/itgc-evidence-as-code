"""AC-06 unit tests on hand-built settings, plus the password policy and org adapters."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import boto3
import httpx
import pytest
import respx
from moto import mock_aws

from itgc.adapters.aws_iam import AwsIamDirectory, LiveAwsTransport
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    CredentialReport,
    CredentialStatus,
    DirectoryUser,
    OrgMember,
    OrgSettings,
    PasswordPolicy,
)
from itgc.adapters.github import GitHubOrg, LiveGitHubTransport
from itgc.config import AuthenticationPolicy, RunConfig
from itgc.controls.ac06_authentication.control import AC06Authentication, AC06Populations
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
START = datetime(2025, 10, 1, tzinfo=UTC)
GOOD = PasswordPolicy(True, 14, True, True, True, True, 90, 24)


def cred(user: str, *, console: bool = True, mfa: bool = True) -> CredentialStatus:
    return CredentialStatus(user, f"arn:aws:iam::111122223333:{'root' if user[0] == '<' else user}",
                            NOW - timedelta(days=400), None if user[0] == "<" else console,
                            NOW - timedelta(days=2) if console else None, mfa,
                            False, None, None, False, None, None)


def build(
    *,
    policy: PasswordPolicy = GOOD,
    standard: AuthenticationPolicy | None = None,
    creds: list[CredentialStatus] | None = None,
    summary_users: int | None = None,
    account_mfa: int = 1,
    events: list[AuditEvent] | None = None,
    coverage: datetime = START - timedelta(days=30),
    org: OrgSettings | None = OrgSettings("acme", True, "read", False),
    no_2fa: list[str] | None = None,
) -> AC06Populations:
    creds = creds if creds is not None else [cred("<root_account>"), cred("alice"),
                                             cred("svc", console=False, mfa=False)]
    users = [DirectoryUser(c.user, f"AID{c.user}", c.arn, "/", c.created or NOW)
             for c in creds if c.user[0] != "<"]
    n = len(users) if summary_users is None else summary_users
    log = AuditLog("EventSource=iam.amazonaws.com", events or [], START, NOW, coverage)
    return AC06Populations(
        policy=sourced(policy, "E-001"),
        summary=sourced({"Users": n, "AccountMFAEnabled": account_mfa}, "E-002"),
        users=sourced(users, "E-003"),
        creds=sourced(CredentialReport(NOW, creds), "E-004"),
        iam_changes=sourced(log, "E-005"),
        org=sourced(org, "E-006") if org else None,
        no_2fa=sourced([OrgMember(m, 1, "User") for m in no_2fa or []], "E-007") if org else None,
        standard=standard or AuthenticationPolicy.model_validate(
            {"password_max_age_days": 90, "password_reuse_prevention": 24}),
        period_start=START,
    )


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: AC06Populations, ctx: RunContext) -> dict[str, list[AttributeResult]]:
    ctl = AC06Authentication()
    out: dict[str, list[AttributeResult]] = {}
    for occ in ctl.occurrences(p, ctx):
        for r in ctl.test(occ, p, ctx, ["A", "B", "C", "D"]):
            if r.result is not Result.NA:
                out.setdefault(r.attribute_id, []).append(r)
    return out


def flags(p: AC06Populations, ctx: RunContext) -> dict[str, str]:
    return {a: "".join(r.result.value[0] for r in rs) for a, rs in results(p, ctx).items()}


def test_compliant_settings_pass(ctx: RunContext) -> None:
    p = build()
    assert flags(p, ctx) == {"A": "P", "B": "P", "C": "P", "D": "P"}
    assert [o.key for o in AC06Authentication().occurrences(p, ctx)] == [
        "AWS account:111122223333", "GitHub organization:acme"]


def test_short_and_simple_password_policy(ctx: RunContext) -> None:
    r = results(build(policy=replace(GOOD, minimum_length=8, require_symbols=False)), ctx)
    assert r["A"][0].result is Result.EXCEPTION
    assert "below the standard's 14" in r["A"][0].comment and "symbols" in r["A"][0].comment


def test_no_password_policy(ctx: RunContext) -> None:
    f = flags(build(policy=PasswordPolicy(exists=False)), ctx)
    assert f["A"] == "E" and f["B"] == "E"


@pytest.mark.parametrize(("policy", "expected"), [
    (replace(GOOD, max_age_days=None), "E"),
    (replace(GOOD, max_age_days=180), "E"),
    (replace(GOOD, max_age_days=60), "P"),
    (replace(GOOD, reuse_prevention=5), "E"),
])
def test_rotation_and_reuse(ctx: RunContext, policy: PasswordPolicy, expected: str) -> None:
    assert flags(build(policy=policy), ctx)["B"] == expected


def test_rotation_wording_without_a_policy(ctx: RunContext) -> None:
    """Found on a live run: "Maximum age not set exceeds the standard's 90 days"."""
    r = results(build(policy=PasswordPolicy(exists=False)), ctx)["B"][0]
    assert r.comment == ("Passwords never expire (standard: at most 90 days); previous "
                         "passwords can be reused (standard: 24).")
    r = results(build(policy=replace(GOOD, max_age_days=180, reuse_prevention=5)), ctx)["B"][0]
    assert r.comment == ("Maximum age 180 days (standard: at most 90 days); only 5 previous "
                         "password(s) remembered (standard: 24).")


def test_rotation_not_required_is_na(ctx: RunContext) -> None:
    std = AuthenticationPolicy.model_validate({})
    assert "B" not in flags(build(policy=replace(GOOD, max_age_days=None), standard=std), ctx)


def test_each_console_user_without_mfa_is_an_exception(ctx: RunContext) -> None:
    creds = [cred("<root_account>", mfa=False), cred("alice", mfa=False), cred("bob"),
             cred("svc", console=False, mfa=False)]
    r = results(build(creds=creds, account_mfa=0), ctx)["C"]
    assert [(x.result, x.sub_item) for x in r] == [
        (Result.EXCEPTION, "<root_account>"), (Result.EXCEPTION, "alice")]


def test_github_2fa_not_required(ctx: RunContext) -> None:
    r = results(build(org=OrgSettings("acme", False, "read", False)), ctx)["D"][0]
    assert r.result is Result.EXCEPTION and "false" in r.comment


def test_without_code_host_only_aws_is_tested(ctx: RunContext) -> None:
    p = build(org=None)
    assert [o.key for o in AC06Authentication().occurrences(p, ctx)] == [
        "AWS account:111122223333"]
    assert "IPE-AC06-05" not in {r.check_id for r in AC06Authentication().ipe_checks(p, ctx)}


# ---------------------------------------------------------------- IPE


def ipe(p: AC06Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in AC06Authentication().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_summary_user_count(ctx: RunContext) -> None:
    r = ipe(build(summary_users=3), ctx)["IPE-AC06-01"]
    assert r.result is IPEResult.EXCEPTION and r.check_type.value == "Completeness"


def test_ipe_root_mfa_disagrees(ctx: RunContext) -> None:
    assert ipe(build(account_mfa=0), ctx)["IPE-AC06-03"].result is IPEResult.EXCEPTION


def test_ipe_policy_changed_since_period_start(ctx: RunContext) -> None:
    ev = AuditEvent("ev1", datetime(2026, 4, 2, tzinfo=UTC), "UpdateAccountPasswordPolicy",
                    "iam.amazonaws.com", "admin", False)
    other = replace(ev, event_id="ev2", event_name="CreateUser")
    r = ipe(build(events=[ev, other]), ctx)["IPE-AC06-04"]
    assert [d.key for d in r.unexplained] == ["ev1"]
    assert r.alternative_procedures


def test_ipe_cloudtrail_does_not_cover_period(ctx: RunContext) -> None:
    r = ipe(build(coverage=START + timedelta(days=200)), ctx)["IPE-AC06-04"]
    assert r.unexplained[0].key == "CloudTrail coverage"


@pytest.mark.parametrize(("org", "no_2fa", "side"), [
    (OrgSettings("acme", None, None, None), [], "Security settings not returned"),
    (OrgSettings("acme", True, "read", False), ["dev"], "Member without 2FA"),
])
def test_ipe_github_settings(ctx: RunContext, org: OrgSettings, no_2fa: list[str],
                             side: str) -> None:
    r = ipe(build(org=org, no_2fa=no_2fa), ctx)["IPE-AC06-05"]
    assert r.result is IPEResult.EXCEPTION and r.unexplained[0].side.startswith(side)


def test_unobservable_2fa_setting_fails_d(ctx: RunContext) -> None:
    r = results(build(org=OrgSettings("acme", None, None, None)), ctx)["D"][0]
    assert r.result is Result.EXCEPTION


# ---------------------------------------------------------------- adapters


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield


def test_missing_password_policy_is_evidence_not_an_error(aws_env: None, tmp_path: Path) -> None:
    d = AwsIamDirectory(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path, "live"))
    s = d.password_policy()
    assert s.value == PasswordPolicy(exists=False)
    assert s.evidence.raw_path == "evidence/aws/iam/GetAccountPasswordPolicy.json"
    assert b"NoSuchEntity" in (tmp_path / s.evidence.raw_path).read_bytes()


def test_password_policy_and_summary_live(aws_env: None, tmp_path: Path) -> None:
    iam = boto3.client("iam")
    iam.update_account_password_policy(MinimumPasswordLength=12, RequireSymbols=True,
                                       MaxPasswordAge=60, PasswordReusePrevention=10)
    iam.create_user(UserName="alice")
    d = AwsIamDirectory(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path, "live"))
    p = d.password_policy().value
    assert (p.exists, p.minimum_length, p.require_symbols, p.max_age_days,
            p.reuse_prevention) == (True, 12, True, 60, 10)
    assert d.account_summary().value["Users"] == 1


@respx.mock
def test_org_settings(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    respx.get("https://api.github.com/user").mock(
        return_value=httpx.Response(200, json={"login": "auditor"}))
    respx.get("https://api.github.com/orgs/acme").mock(return_value=httpx.Response(
        200, json={"login": "acme", "two_factor_requirement_enabled": True,
                   "default_repository_permission": "read"}))
    s = GitHubOrg(LiveGitHubTransport(), EvidenceStore(tmp_path, "live"), "acme").org_settings()
    assert s.value.two_factor_required is True
    assert s.evidence.raw_path == "evidence/github/orgs.json"
