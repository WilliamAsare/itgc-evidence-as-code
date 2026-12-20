"""CM-02 unit tests on small hand-built populations, plus the pull request adapters."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import respx

from itgc.adapters.capabilities import Commit, IdentityLink, PullDetail, PullRequest, Review
from itgc.adapters.github import GitHubOrg, LiveGitHubTransport
from itgc.config import RunConfig
from itgc.controls.cm02_change_segregation.control import (
    CM02ChangeSegregation,
    CM02Populations,
    ReviewData,
    latest_states,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
MERGED = datetime(2026, 3, 10, 14, 0, tzinfo=UTC)


def approve(who: str, *, commit: str = "head1", at: datetime = MERGED - timedelta(hours=1),
            state: str = "APPROVED") -> Review:
    return Review(who, state, at, commit)


def build(
    cfg: RunConfig,
    *,
    reviews: list[Review] | None = None,
    merged_by: str | None = "rev",
    commit_authors: list[str] = ("dev",),  # type: ignore[assignment]
    links: list[IdentityLink] | None = None,
    extra_commits: list[Commit] | None = None,
    detail_head: str = "head1",
) -> CM02Populations:
    pr = PullRequest("app", 1, "CHG-1: x", "", "dev", "feature/x", "head1", "main",
                     MERGED - timedelta(days=1), MERGED, "merge1")
    branch = [Commit("app", "merge1", "x (#1)", "dev", "web-flow", MERGED, 1),
              *(extra_commits or [])]
    pr_commits = [Commit("app", f"c{i}", "wip", a, a, MERGED - timedelta(hours=5 - i), 1)
                  for i, a in enumerate(commit_authors)]
    pr_commits[-1] = Commit("app", "head1", "x", commit_authors[-1], commit_authors[-1],
                            MERGED - timedelta(hours=2), 1)
    assoc = {c.sha: [] for c in extra_commits or []}
    data = ReviewData(
        "app", sourced([pr], "E-001"), sourced(branch, "E-002"),
        sourced(assoc, "E-003") if extra_commits else None,
        sourced({1: PullDetail(1, "dev", detail_head, MERGED, "merge1", merged_by)}, "E-004"),
        sourced({1: reviews if reviews is not None else [approve("rev")]}, "E-005"),
        sourced({1: pr_commits}, "E-006"))
    return CM02Populations({"app": data}, sourced(links or [], "E-007"), cfg.period, "main")


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def res(p: CM02Populations, ctx: RunContext, key: str = "app#1") -> dict[str, AttributeResult]:
    rs = CM02ChangeSegregation().test(Occurrence(key, key), p, ctx, ["A", "B", "C"])
    return {r.attribute_id: r for r in rs}


def outcome(p: CM02Populations, ctx: RunContext, key: str = "app#1") -> str:
    return "".join(r.result.value[0] for r in res(p, ctx, key).values())


def test_independent_change_passes(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert outcome(build(demo_cfg), ctx) == "PPP"


def test_commit_author_approving_is_self_approval(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, commit_authors=["dev", "helper"],
              reviews=[approve("rev"), approve("helper")])
    r = res(p, ctx)
    assert r["A"].result is Result.EXCEPTION and "author of commits" in r["A"].comment
    assert r["C"].result is Result.PASS  # rev is still independent


def test_second_login_of_the_author_is_the_same_person(demo_cfg: RunConfig,
                                                       ctx: RunContext) -> None:
    links = [IdentityLink("E1", None, "dev"), IdentityLink("E1", None, "dev-alt")]
    p = build(demo_cfg, reviews=[approve("dev-alt")], links=links)
    assert outcome(p, ctx) == "EPE"


def test_author_merged(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert outcome(build(demo_cfg, merged_by="dev"), ctx) == "PEP"


def test_merger_unknown(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert res(build(demo_cfg, merged_by=None), ctx)["B"].result is Result.EXCEPTION


def test_no_reviews(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert outcome(build(demo_cfg, reviews=[]), ctx) == "NPE"


def test_stale_approval(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = res(build(demo_cfg, reviews=[approve("rev", commit="c0")]), ctx)["C"]
    assert r.result is Result.EXCEPTION and "never approved" in r.comment


def test_approval_after_merge(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg, reviews=[approve("rev", at=MERGED + timedelta(minutes=5))])
    assert res(p, ctx)["C"].result is Result.EXCEPTION


@pytest.mark.parametrize(("reviews", "approved"), [
    ([approve("rev", at=MERGED - timedelta(hours=3), state="CHANGES_REQUESTED"),
      approve("rev")], True),
    ([approve("rev", at=MERGED - timedelta(hours=3)),
      approve("rev", state="CHANGES_REQUESTED")], False),
    ([approve("rev", at=MERGED - timedelta(hours=3)),
      approve("rev", state="DISMISSED")], False),
    ([approve("rev"), approve("rev", at=MERGED - timedelta(minutes=10), state="COMMENTED")],
     True),
])
def test_latest_review_state_counts(reviews: list[Review], approved: bool) -> None:
    assert ("rev" in latest_states(reviews)
            and latest_states(reviews)["rev"].state == "APPROVED") is approved


def test_direct_push(demo_cfg: RunConfig, ctx: RunContext) -> None:
    push = Commit("app", "abc1234ff", "hotfix", "ops", "ops", MERGED + timedelta(days=1), 1)
    p = build(demo_cfg, extra_commits=[push])
    assert outcome(p, ctx, "app@abc1234") == "NEE"


# ---------------------------------------------------------------- IPE


def _ipe(p: CM02Populations, ctx: RunContext) -> dict[str, Any]:
    return {r.check_id: r for r in CM02ChangeSegregation().ipe_checks(p, ctx)}


def test_ipe_clean(demo_cfg: RunConfig, ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in _ipe(build(demo_cfg), ctx).values())


def test_ipe_detail_disagrees_with_list(demo_cfg: RunConfig, ctx: RunContext) -> None:
    r = _ipe(build(demo_cfg, detail_head="other"), ctx)["IPE-CM02-02/app"]
    assert r.result is IPEResult.EXCEPTION and r.unexplained[0].side == "head disagrees"


def test_ipe_commit_listing_incomplete(demo_cfg: RunConfig, ctx: RunContext) -> None:
    p = build(demo_cfg)
    p.repos["app"].pr_commits.value[1].pop()
    r = _ipe(p, ctx)["IPE-CM02-03/app"]
    assert r.result is IPEResult.EXCEPTION and r.check_type.value == "Integrity"


# ---------------------------------------------------------------- adapter


@respx.mock
def test_pull_reviews_and_details_bundled(monkeypatch: pytest.MonkeyPatch,
                                          tmp_path: Path) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "t")
    base = "https://api.github.com/repos/acme/app/pulls"
    respx.get("https://api.github.com/user").mock(
        return_value=httpx.Response(200, json={"login": "auditor"}))
    for n in (7, 8):
        respx.get(f"{base}/{n}/reviews").mock(return_value=httpx.Response(200, json=[
            {"user": {"login": "rev"}, "state": "APPROVED", "submitted_at": "2026-03-10T12:00:00Z",
             "commit_id": f"h{n}"}]))
        respx.get(f"{base}/{n}").mock(return_value=httpx.Response(200, json={
            "number": n, "user": {"login": "dev"}, "head": {"sha": f"h{n}"},
            "merged_at": "2026-03-10T13:00:00Z", "merge_commit_sha": f"m{n}",
            "merged_by": {"login": "rev"}}))
    org = GitHubOrg(LiveGitHubTransport(), EvidenceStore(tmp_path, "live"), "acme")
    reviews = org.pull_reviews("app", [8, 7])
    assert sorted(reviews.value) == [7, 8] and reviews.value[7][0].reviewer == "rev"
    assert reviews.evidence.raw_path == "evidence/github/repos_app_pulls_reviews.json"
    assert "{number}/reviews for 2 pull request(s)" in reviews.evidence.call
    details = org.pull_details("app", [7])
    assert details.value[7].merged_by == "rev"
    assert details.evidence.raw_path == "evidence/github/repos_app_pulls_detail.json"
