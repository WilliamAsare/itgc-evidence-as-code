"""CM-03 unit tests: effective protection, attributes, IPE, and the GitHub adapter."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from itgc.adapters.capabilities import AuditEvent, AuditLog, BranchSettings, Repository
from itgc.adapters.github import GitHubOrg, LiveGitHubTransport, ReadOnlyClient, ReadOnlyViolation
from itgc.config import AuditPeriod, GitHubConfig, RunConfig
from itgc.controls.cm03_branch_protection.control import (
    CM03BranchProtection,
    CM03Populations,
    effective,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
PERIOD = AuditPeriod.model_validate({"start": "2025-10-01", "end": "2026-09-30",
                                     "label": "FY2026"})

CLASSIC: dict[str, Any] = {
    "required_status_checks": {"strict": True, "contexts": ["ci"], "checks": []},
    "enforce_admins": {"enabled": True},
    "required_pull_request_reviews": {"dismiss_stale_reviews": True,
                                      "required_approving_review_count": 1},
    "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False},
}
SRC = {"ruleset_source_type": "Repository", "ruleset_source": "acme/app", "ruleset_id": 7}
RULES: list[dict[str, Any]] = [
    {"type": "deletion", **SRC}, {"type": "non_fast_forward", **SRC},
    {"type": "pull_request", **SRC, "parameters": {
        "required_approving_review_count": 2, "dismiss_stale_reviews_on_push": True}},
    {"type": "required_status_checks", **SRC, "parameters": {
        "required_status_checks": [{"context": "build"}]}},
]
RULESET = {"id": 7, "name": "main", "source_type": "Repository", "enforcement": "active",
           "bypass_actors": []}


def settings(classic: dict[str, Any] | None = None, rules: list[dict[str, Any]] | None = None,
             rulesets: list[dict[str, Any]] | None = None, *, classic_status: int | None = None,
             rules_status: int = 200, repo: str = "app") -> BranchSettings:
    status = classic_status or (200 if classic else 404)
    return BranchSettings(repo, "main", status, classic, rules_status, rules or [], 200,
                          rulesets if rulesets is not None else ([RULESET] if rules else []))


def gh_event(name: str, when: datetime, repo: str = "app", actor: str = "dev1") -> AuditEvent:
    return AuditEvent(name + str(when), when, name, "github.com", actor, False,
                      (("GitHub::Repository", repo), ("GitHub::Branch", "main")))


def build(*branches: BranchSettings, events: list[AuditEvent] | None = None,
          coverage: datetime = datetime(2025, 6, 1, tzinfo=UTC),
          gh: dict[str, Any] | None = None) -> CM03Populations:
    branches = branches or (settings(CLASSIC),)
    repos = [Repository(b.repo, False, "main", ("production",)) for b in branches]
    cfg = GitHubConfig.model_validate(
        {"org": "acme", "production_repos": [b.repo for b in branches], **(gh or {})})
    log = AuditLog("created:2025-10-01..2026-09-30", events or [],
                   datetime(2025, 10, 1, tzinfo=UTC), datetime(2026, 9, 30, 23, 59, tzinfo=UTC),
                   coverage)
    return CM03Populations(
        repositories=sourced(repos, "E-001"),
        settings={b.repo: sourced(b, f"E-1{i}") for i, b in enumerate(branches)},
        audit=sourced(log, "E-002"), period=PERIOD, gh=cfg)


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def results(p: CM03Populations, ctx: RunContext, repo: str = "app"
            ) -> dict[str, AttributeResult]:
    ctl = CM03BranchProtection()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.fields["Repository"] == repo)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B", "C", "D"])}


def flags(p: CM03Populations, ctx: RunContext) -> str:
    return "".join(r.result.value[0] for r in results(p, ctx).values())


# ------------------------------------------------------------ effective protection


def test_classic_protection_compliant(ctx: RunContext) -> None:
    p = build()
    assert flags(p, ctx) == "PPPP"
    assert CM03BranchProtection().occurrences(p, ctx)[0].key == "app:main"


def test_ruleset_protection_compliant(ctx: RunContext) -> None:
    p = effective(settings(rules=RULES))
    assert (p.approvals, p.stale_dismissed, p.force_push_blocked, p.deletion_blocked,
            p.status_checks, p.admins_enforced) == (2, True, True, True, ["build"], None)
    assert p.sources == ["ruleset main (Repository)"]
    assert flags(build(settings(rules=RULES)), ctx) == "PPPP"


def test_classic_and_ruleset_combine() -> None:
    weak = {**CLASSIC, "allow_force_pushes": {"enabled": True},
            "required_pull_request_reviews": {"required_approving_review_count": 1}}
    p = effective(settings(weak, RULES))
    assert p.approvals == 2 and p.stale_dismissed and p.force_push_blocked
    assert p.status_checks == ["build", "ci"] and len(p.sources) == 2


def test_unprotected_branch(ctx: RunContext) -> None:
    r = results(build(settings()), ctx)
    assert {x.result for x in r.values()} == {Result.EXCEPTION}
    assert "no branch protection" in r["A"].comment


# ----------------------------------------------------------------- attributes


@pytest.mark.parametrize(("change", "text"), [
    ({"required_pull_request_reviews": None}, "0 approving"),
    ({"required_pull_request_reviews": {"required_approving_review_count": 1}}, "not dismissed"),
])
def test_reviews(ctx: RunContext, change: dict[str, Any], text: str) -> None:
    r = results(build(settings({**CLASSIC, **change})), ctx)["A"]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_last_push_approval_satisfies_stale_requirement(ctx: RunContext) -> None:
    rpr = {"required_approving_review_count": 1, "require_last_push_approval": True}
    p = build(settings({**CLASSIC, "required_pull_request_reviews": rpr}))
    assert results(p, ctx)["A"].result is Result.PASS


def test_policy_thresholds_are_configurable(ctx: RunContext) -> None:
    rpr = {"required_approving_review_count": 1}
    p = build(settings({**CLASSIC, "required_pull_request_reviews": rpr}),
              gh={"required_approvals": 2, "require_stale_review_dismissal": False})
    r = results(p, ctx)["A"]
    assert "policy requires 2" in r.comment and "dismissed" not in r.comment


@pytest.mark.parametrize(("b", "text"), [
    (settings({**CLASSIC, "enforce_admins": {"enabled": False}}), "not enforced for admin"),
    (settings({**CLASSIC, "required_pull_request_reviews": {
        **CLASSIC["required_pull_request_reviews"],
        "bypass_pull_request_allowances": {"users": [{"login": "lead"}]}}}), "user lead"),
    (settings(rules=RULES, rulesets=[{**RULESET, "bypass_actors": [
        {"actor_id": 5, "actor_type": "RepositoryRole", "bypass_mode": "always"}]}]),
     "RepositoryRole admin (always) via ruleset main"),
])
def test_bypass(ctx: RunContext, b: BranchSettings, text: str) -> None:
    r = results(build(b), ctx)["B"]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_override_used_in_period(ctx: RunContext) -> None:
    ev = [gh_event("protected_branch.policy_override", datetime(2026, 6, 18, 22, 41, tzinfo=UTC),
                   actor="ops1"),
          gh_event("protected_branch.policy_override", datetime(2026, 6, 1, tzinfo=UTC), "other")]
    r = results(build(events=ev), ctx)["B"]
    assert r.result is Result.EXCEPTION
    assert r.comment == "Protection was overridden by ops1 at 2026-06-18 22:41 UTC."


@pytest.mark.parametrize(("change", "text"), [
    ({"allow_force_pushes": {"enabled": True}}, "Force pushes allowed"),
    ({"allow_deletions": {"enabled": True}}, "Branch deletion allowed"),
])
def test_history_protection(ctx: RunContext, change: dict[str, Any], text: str) -> None:
    r = results(build(settings({**CLASSIC, **change})), ctx)["C"]
    assert r.result is Result.EXCEPTION and r.comment.startswith(text)


def test_no_status_checks(ctx: RunContext) -> None:
    p = build(settings({**CLASSIC, "required_status_checks": None}))
    assert results(p, ctx)["D"].result is Result.EXCEPTION


# ------------------------------------------------------------------------ IPE


def ipe(p: CM03Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in CM03BranchProtection().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_hidden_settings(ctx: RunContext) -> None:
    hidden = settings(classic_status=403, rules=RULES, rulesets=[
        {k: v for k, v in RULESET.items() if k != "bypass_actors"}])
    r = ipe(build(hidden), ctx)["IPE-CM03-02"]
    assert {d.side for d in r.unexplained} == {"classic protection not visible",
                                               "Ruleset bypass actors not visible"}


def test_ipe_ruleset_not_retrieved(ctx: RunContext) -> None:
    org_rule = {"type": "non_fast_forward", "ruleset_id": 99,
                "ruleset_source_type": "Organization"}
    r = ipe(build(settings(CLASSIC, [org_rule], [])), ctx)["IPE-CM03-03"]
    assert r.result is IPEResult.EXCEPTION and "Organization" in r.unexplained[0].detail


def test_ipe_protection_changed_in_period(ctx: RunContext) -> None:
    ev = [gh_event("protected_branch.update", datetime(2026, 2, 1, tzinfo=UTC)),
          gh_event("protected_branch.policy_override", datetime(2026, 3, 1, tzinfo=UTC)),
          gh_event("repo.create", datetime(2026, 3, 1, tzinfo=UTC))]
    r = ipe(build(events=ev), ctx)["IPE-CM03-04"]
    assert [d.detail.split(" by ")[0] for d in r.unexplained] == ["protected_branch.update"]
    assert r.alternative_procedures


def test_ipe_audit_log_coverage(ctx: RunContext) -> None:
    r = ipe(build(coverage=datetime(2026, 1, 1, tzinfo=UTC)), ctx)["IPE-CM03-04"]
    assert r.unexplained[0].key == "Audit log coverage"


def test_ipe_repo_scope(ctx: RunContext) -> None:
    p = build()
    p.repositories = sourced([Repository("app", False, "main", ()),
                              Repository("other", False, "main", ("production",))], "E-001")
    r = ipe(p, ctx)["IPE-CM03-01"]
    assert {d.key for d in r.unexplained} == {"app", "other"}


# --------------------------------------------------------------------- adapter


@respx.mock
def test_branch_settings_live(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    respx.get("https://api.github.com/user").mock(
        return_value=httpx.Response(200, json={"login": "auditor"}))
    base = "https://api.github.com/repos/acme/app"
    respx.get(f"{base}/branches/main/protection").mock(return_value=httpx.Response(
        404, json={"message": "Branch not protected"}))
    respx.get(f"{base}/rules/branches/main").mock(return_value=httpx.Response(200, json=RULES))
    respx.get(f"{base}/rulesets").mock(return_value=httpx.Response(200, json=[{"id": 7}]))
    respx.get(f"{base}/rulesets/7").mock(return_value=httpx.Response(200, json=RULESET))
    org = GitHubOrg(LiveGitHubTransport(), EvidenceStore(tmp_path, "live"), "acme")
    s = org.branch_settings("app", "main")
    assert (s.value.classic_status, s.value.classic, s.value.rulesets) == (404, None, [RULESET])
    assert len(s.value.effective_rules) == 4
    assert s.evidence.raw_path == "evidence/github/repos_app_branch_main_protection.json"
    assert all(c.request.method == "GET" for c in respx.calls)
    assert org.branch_settings("app", "main") is s  # cached


@respx.mock
def test_unexpected_status_still_raises() -> None:
    respx.get("https://api.github.com/x").mock(return_value=httpx.Response(500))
    with pytest.raises(httpx.HTTPStatusError):
        ReadOnlyClient("t").get("/x", (403, 404))


def test_github_client_blocks_writes() -> None:
    with pytest.raises(ReadOnlyViolation):
        ReadOnlyClient("t").request("PUT", "/repos/acme/app/branches/main/protection")
