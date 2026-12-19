"""CM-01 unit tests on small hand-built populations, plus the GitHub change adapters."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from itgc.adapters.capabilities import (
    ChangeTicket,
    CheckRun,
    Commit,
    Employee,
    IdentityLink,
    PullRequest,
    Repository,
)
from itgc.adapters.csv_reports import ChangeTicketRow, ReportFormatError, parse_rows
from itgc.adapters.github import GitHubOrg, LiveGitHubTransport
from itgc.config import RunConfig
from itgc.controls.cm01_change_authorization.control import (
    CM01ChangeAuthorization,
    CM01Populations,
    RepoData,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
MERGED = datetime(2026, 3, 10, 14, 0, tzinfo=UTC)


def pull(n: int, *, title: str = "", merged: datetime | None = MERGED, base: str = "main",
         author: str = "dev-gh", branch: str = "feature/x") -> PullRequest:
    return PullRequest("app", n, title or f"CHG-{n}: change {n}", "", author, branch,
                       f"head{n}", base, MERGED - timedelta(days=2), merged,
                       f"merge{n}" if merged else None)


def commit(sha: str, msg: str = "change", when: datetime = MERGED,
           author: str = "dev-gh") -> Commit:
    return Commit("app", sha, msg, author, "web-flow", when, 1)


def ticket(tid: str, *, approver: str | None = "lead@x.example",
           approved: datetime | None = MERGED - timedelta(days=1), ctype: str = "Normal",
           status: str = "Closed") -> ChangeTicket:
    return ChangeTicket(tid, "summary", ctype, "app", "dev@x.example",
                        MERGED - timedelta(days=3), approver, approved, status)


def ok_runs(sha: str) -> list[CheckRun]:
    return [CheckRun("build", "completed", "success", MERGED, "github-actions"),
            CheckRun("unit-tests", "completed", "success", MERGED, "github-actions")]


def build(
    cfg: RunConfig,
    *,
    pulls: list[PullRequest] | None = None,
    commits: list[Commit] | None = None,
    checks: dict[str, list[CheckRun]] | None = None,
    tickets: list[ChangeTicket] | None = None,
    assoc: dict[str, list[int]] | None = None,
    repos: list[Repository] | None = None,
    ticket_params: dict[str, Any] | None = None,
) -> CM01Populations:
    pulls = pulls if pulls is not None else [pull(1)]
    commits = commits if commits is not None else [
        commit(p.merge_commit_sha) for p in pulls if p.merge_commit_sha and p.base_ref == "main"
        and p.merged_at and cfg.period.contains(p.merged_at.date())]
    if checks is None:
        checks = {p.head_sha: ok_runs(p.head_sha) for p in pulls}
    tickets = tickets if tickets is not None else [ticket(f"CHG-{p.number}") for p in pulls]
    t_ev = replace(fake_evidence("E-005"), parameters=ticket_params if ticket_params is not None
                   else {"created_from": "2025-07-01", "created_to": "2026-12-18"})
    return CM01Populations(
        repositories=sourced(repos if repos is not None
                             else [Repository("app", False, "main", ("production",))], "E-001"),
        repos={"app": RepoData("app", sourced(pulls, "E-002"), sourced(commits, "E-003"),
                               sourced(assoc, "E-006") if assoc is not None else None,
                               sourced(checks, "E-004"))},
        tickets=Sourced(tickets, t_ev),
        roster=sourced([Employee("E1", "Dev One", "dev@x.example", "Eng", "Engineer", None,
                                 date(2020, 1, 1), None, "Active")], "E-007"),
        idmap=sourced([IdentityLink("E1", None, "dev-gh")], "E-008"),
        period=cfg.period,
        configured_repos=["app"],
        production_topic="production",
        branch="main",
    )


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def one(p: CM01Populations, ctx: RunContext, key: str, attr: str) -> AttributeResult:
    (r,) = CM01ChangeAuthorization().test(Occurrence(key, key), p, ctx, [attr])
    return r


# ---------------------------------------------------------------- population


def test_population_excludes_unmerged_out_of_period_and_other_bases(demo_cfg: RunConfig) -> None:
    p = build(demo_cfg, pulls=[pull(1), pull(2, merged=None),
                               pull(3, merged=datetime(2025, 9, 30, 23, tzinfo=UTC)),
                               pull(4, base="release")])
    assert [c.key for c in p.changes] == ["app#1"]


def test_direct_push_becomes_a_change(demo_cfg: RunConfig) -> None:
    p = build(demo_cfg, commits=[commit("merge1"), commit("abc1234def", "Tweak CHG-9 config")],
              assoc={"abc1234def": []})
    push = p.by_key["app@abc1234"]
    assert push.kind == "Direct push" and push.ticket_refs == ["CHG-9"]


def test_commit_belonging_to_a_pr_is_not_a_separate_change(demo_cfg: RunConfig) -> None:
    p = build(demo_cfg, commits=[commit("merge1"), commit("inner")], assoc={"inner": [1]})
    assert [c.key for c in p.changes] == ["app#1"]


# ---------------------------------------------------------------- attribute A


def test_a_ticket_in_title(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert one(build(demo_cfg), ctx, "app#1", "A").result is Result.PASS


def test_a_ticket_in_branch_only(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, pulls=[pull(1, title="No key", branch="feature/chg-1-fix")])
    assert one(p, ctx, "app#1", "A").result is Result.PASS


def test_a_no_ticket(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, pulls=[pull(1, title="Hotfix")])
    r = one(p, ctx, "app#1", "A")
    assert r.result is Result.EXCEPTION and "references no change ticket" in r.comment


def test_a_ticket_missing_from_export(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = one(build(demo_cfg, tickets=[]), ctx, "app#1", "A")
    assert r.result is Result.EXCEPTION and "not in the change ticket export" in r.comment


def test_a_rejected_ticket(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, tickets=[ticket("CHG-1", status="Rejected")])
    assert one(p, ctx, "app#1", "A").result is Result.EXCEPTION


# ---------------------------------------------------------------- attribute B


def test_b_passing_checks(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert one(build(demo_cfg), ctx, "app#1", "B").result is Result.PASS


@pytest.mark.parametrize("runs", [
    [],
    [CheckRun("unit-tests", "completed", "failure", MERGED, "gha")],
    [CheckRun("build", "completed", "success", MERGED, "gha"),
     CheckRun("unit-tests", "in_progress", None, None, "gha")],
    [CheckRun("codeql", "completed", "skipped", MERGED, "gha")],
])
def test_b_missing_failed_incomplete_or_no_success(demo_cfg: RunConfig, ctx: RunContext,
                                                    runs: list[CheckRun]) -> None:
    p = build(demo_cfg, checks={"head1": runs})
    assert one(p, ctx, "app#1", "B").result is Result.EXCEPTION


def test_b_skipped_alongside_success_passes(demo_cfg: RunConfig, ctx: RunContext) -> None:
    runs = [*ok_runs("head1"), CheckRun("codeql", "completed", "skipped", MERGED, "gha")]
    assert one(build(demo_cfg, checks={"head1": runs}), ctx, "app#1", "B").result is Result.PASS


# ---------------------------------------------------------------- attribute C


def test_c_approved_before_merge(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert one(build(demo_cfg), ctx, "app#1", "C").result is Result.PASS


def test_c_approved_after_merge(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, tickets=[ticket("CHG-1", approved=MERGED + timedelta(minutes=1))])
    r = one(p, ctx, "app#1", "C")
    assert r.result is Result.EXCEPTION and "after deployment" in r.comment


def test_c_self_approved(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, tickets=[ticket("CHG-1", approver="DEV@x.example")])
    r = one(p, ctx, "app#1", "C")
    assert r.result is Result.EXCEPTION and "change author" in r.comment


def test_c_no_approval_recorded(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, tickets=[ticket("CHG-1", approver=None, approved=None)])
    assert one(p, ctx, "app#1", "C").result is Result.EXCEPTION


def test_c_emergency_is_na(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, tickets=[ticket("CHG-1", ctype="Emergency",
                                        approved=MERGED + timedelta(days=1))])
    r = one(p, ctx, "app#1", "C")
    assert r.result is Result.NA and "CM-04" in r.comment


def test_c_no_ticket(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert one(build(demo_cfg, tickets=[]), ctx, "app#1", "C").result is Result.EXCEPTION


# ---------------------------------------------------------------- IPE


def _ipe(p: CM01Populations, ctx: RunContext) -> dict[str, Any]:
    return {r.check_id: r for r in CM01ChangeAuthorization().ipe_checks(p, ctx)}


def test_ipe_clean(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in _ipe(build(demo_cfg), ctx).values())


def test_ipe_untagged_production_repo(demo_cfg: RunConfig, ctx: RunContext) -> None:
    repos = [Repository("app", False, "main", ("production",)),
             Repository("billing", False, "main", ("production",))]
    r = _ipe(build(demo_cfg, repos=repos), ctx)["IPE-CM01-01"]
    assert [(d.key, d.side) for d in r.unexplained] == [
        ("billing", "Tagged production, not in scope")]


def test_ipe_direct_push_is_explained(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, commits=[commit("merge1"), commit("push1")], assoc={"push1": []})
    r = _ipe(p, ctx)["IPE-CM01-02/app"]
    assert r.result is IPEResult.PASS
    assert [d.key for d in r.differences] == ["push1"]
    assert "added to the population" in r.differences[0].explanation


def test_ipe_merge_commit_missing_from_branch(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = _ipe(build(demo_cfg, commits=[]), ctx)["IPE-CM01-02/app"]
    assert r.result is IPEResult.EXCEPTION
    assert r.unexplained[0].side == "Pull request merge commit not on branch history"


def test_ipe_ticket_window_and_consistency(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, ticket_params={"created_from": "2025-11-01", "created_to": "2026-12-18"},
              tickets=[ticket("CHG-1"), ticket("CHG-1"), ticket("CHG-2", approved=None)])
    r = _ipe(p, ctx)["IPE-CM01-03"]
    assert {d.side for d in r.unexplained} == {
        "Window does not cover the audit period", "Duplicate ticket ID", "Approval incomplete"}


# ---------------------------------------------------------------- adapters


def test_ticket_rows_require_known_type_and_utc() -> None:
    hdr = ("ticket_id,summary,change_type,repository,requested_by_email,created_at,"
           "approved_by_email,approved_at,status\n")
    ok = hdr + "CHG-1,s,Normal,app,a@x,2026-01-01T10:00:00Z,b@x,2026-01-02T09:00:00,Closed\n"
    (row,) = parse_rows(ok.encode(), ChangeTicketRow, "t.csv")
    assert row.created_at.tzinfo is not None and row.approved_at is not None
    assert row.approved_at.tzinfo is not None  # naive export times are read as UTC
    with pytest.raises(ReportFormatError, match="line 2"):
        parse_rows((hdr + "CHG-1,s,Urgent,app,a@x,2026-01-01T10:00:00Z,,,Closed\n").encode(),
                   ChangeTicketRow, "t.csv")


@respx.mock
def test_github_check_runs_bundled_into_one_evidence_file(monkeypatch: pytest.MonkeyPatch,
                                                          tmp_path: Path) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    base = "https://api.github.com"
    respx.get(f"{base}/user").mock(return_value=httpx.Response(200, json={"login": "auditor"}))
    for sha, concl in (("aaa", "success"), ("bbb", "failure")):
        respx.get(f"{base}/repos/acme/app/commits/{sha}/check-runs").mock(
            return_value=httpx.Response(200, json={"total_count": 1, "check_runs": [
                {"name": "ci", "status": "completed", "conclusion": concl,
                 "completed_at": "2026-03-10T12:00:00Z", "app": {"slug": "github-actions"}}]}))
    org = GitHubOrg(LiveGitHubTransport(), EvidenceStore(tmp_path, "live"), "acme")
    s = org.check_runs("app", ["bbb", "aaa", "aaa"])
    assert {k: [r.conclusion for r in v] for k, v in s.value.items()} == {
        "aaa": ["success"], "bbb": ["failure"]}
    assert s.evidence.raw_path == "evidence/github/repos_app_commits_check-runs.json"
    assert s.evidence.record_count == 2 and "2 commit(s)" in s.evidence.call
    assert all(c.request.method == "GET" for c in respx.calls)


@respx.mock
def test_github_pulls_and_commits_parse(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    base = "https://api.github.com"
    respx.get(f"{base}/user").mock(return_value=httpx.Response(200, json={"login": "auditor"}))
    respx.get(f"{base}/repos/acme/app/pulls").mock(return_value=httpx.Response(200, json=[
        {"number": 7, "title": "CHG-1: x", "body": None, "user": {"login": "dev"},
         "head": {"ref": "feature/x", "sha": "h7"}, "base": {"ref": "main"},
         "created_at": "2026-03-01T10:00:00Z", "merged_at": None, "merge_commit_sha": None}]))
    route = respx.get(f"{base}/repos/acme/app/commits").mock(return_value=httpx.Response(
        200, json=[{"sha": "c1", "commit": {"message": "m\n\nbody", "committer": {
            "date": "2026-03-02T10:00:00Z"}}, "author": None, "committer": {"login": "web-flow"},
            "parents": [{"sha": "c0"}]}]))
    org = GitHubOrg(LiveGitHubTransport(), EvidenceStore(tmp_path, "live"), "acme")
    (p,) = org.closed_pulls("app", "main").value
    assert p.merged_at is None and p.body == ""
    (c,) = org.branch_commits("app", "main", datetime(2025, 10, 1, tzinfo=UTC),
                              datetime(2026, 9, 30, 23, 59, 59, tzinfo=UTC)).value
    assert c.author_login is None and c.parent_count == 1
    assert route.calls[0].request.url.params["since"] == "2025-10-01T00:00:00Z"
    assert route.calls[0].request.url.params["sha"] == "main"
