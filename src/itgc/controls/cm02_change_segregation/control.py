"""CM-02 Segregation of duties in change management."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import Commit, IdentityLink, PullDetail, Review
from itgc.controls._shared.changes import (
    DIRECT_PUSH,
    Change,
    RepoHistory,
    branch_history_check,
    build_changes,
    collect_history,
    fmt_utc,
    merged_in_period,
)
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import compare_fields
from itgc.ipe.models import CheckType, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.context import RunContext


@dataclass
class ReviewData(RepoHistory):
    details: Sourced[dict[int, PullDetail]]
    reviews: Sourced[dict[int, list[Review]]]
    pr_commits: Sourced[dict[int, list[Commit]]]


def latest_states(reviews: list[Review]) -> dict[str, Review]:
    """Each reviewer's latest decisive review (comments do not change the state)."""
    out: dict[str, Review] = {}
    for r in sorted(reviews, key=lambda r: (r.submitted_at is None, r.submitted_at)):
        if r.state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            out[r.reviewer.lower()] = r
    return out


@dataclass
class CM02Populations:
    repos: dict[str, ReviewData]
    idmap: Sourced[list[IdentityLink]]
    period: AuditPeriod
    branch: str

    @cached_property
    def changes(self) -> list[Change]:
        return build_changes(self.repos, self.period, self.branch)

    @cached_property
    def by_key(self) -> dict[str, Change]:
        return {c.key: c for c in self.changes}

    @cached_property
    def _people(self) -> dict[str, str]:
        return {ln.github_login.lower(): ln.emp_id for ln in self.idmap.value if ln.github_login}

    def person(self, login: str | None) -> str:
        """A person key: the linked employee where known, else the login itself."""
        if not login:
            return "(unknown)"
        return self._people.get(login.lower(), f"login:{login.lower()}")

    def authors(self, c: Change) -> dict[str, list[str]]:
        """person -> logins that authored the change (PR author and commit authors)."""
        logins = [c.author]
        if c.number is not None:
            logins += [x.author_login for x in
                       self.repos[c.repo].pr_commits.value.get(c.number, []) if x.author_login]
        out: dict[str, list[str]] = {}
        for lg in logins:
            names = out.setdefault(self.person(lg), [])
            if lg not in names:
                names.append(lg)
        return out

    def approvals(self, c: Change) -> list[Review]:
        if c.number is None:
            return []
        reviews = self.repos[c.repo].reviews.value.get(c.number, [])
        return [r for r in latest_states(reviews).values() if r.state == "APPROVED"]

    def merged_by(self, c: Change) -> str | None:
        if c.kind == DIRECT_PUSH:
            return c.pusher or c.author
        d = self.repos[c.repo].details.value.get(c.number or -1)
        return d.merged_by if d else None


@register_control
class CM02ChangeSegregation(Control[CM02Populations]):
    requires = ("code_host", "identity_map")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> CM02Populations:
        assert sources.code_host and sources.identity_map
        gh, cfg = sources.code_host, ctx.config
        period, branch = cfg.period, cfg.github.production_branch
        repos: dict[str, ReviewData] = {}
        for repo in cfg.github.production_repos:
            h = collect_history(gh, cfg, repo)
            numbers = [p.number for p in merged_in_period(h, period, branch)]
            repos[repo] = ReviewData(h.name, h.pulls, h.commits, h.commit_pulls,
                                     gh.pull_details(repo, numbers),
                                     gh.pull_reviews(repo, numbers),
                                     gh.pull_commits(repo, numbers))
        return CM02Populations(repos, sources.identity_map.links(), period, branch)

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: CM02Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        out: list[IPECheckResult] = []
        for repo, data in pops.repos.items():
            out.append(branch_history_check(f"IPE-CM02-01/{repo}", d.ipe_checks[0].description,
                                            data, pops.period, pops.branch))
        for repo, data in pops.repos.items():
            merged = merged_in_period(data, pops.period, pops.branch)
            out.append(compare_fields(
                check_id=f"IPE-CM02-02/{repo}",
                population=f"Merged pull requests, {repo}",
                description=d.ipe_checks[1].description,
                source_a=f"Pull request list ({data.pulls.evidence.evidence_id})",
                records_a={str(p.number): {"merged_at": p.merged_at, "merge": p.merge_commit_sha,
                                           "head": p.head_sha} for p in merged},
                source_b=f"Pull request records ({data.details.evidence.evidence_id})",
                records_b={str(n): {"merged_at": x.merged_at, "merge": x.merge_commit_sha,
                                    "head": x.head_sha} for n, x in data.details.value.items()},
                fields=[("merged_at", "merged_at"), ("merge", "merge"), ("head", "head")],
                evidence_refs=[data.pulls.evidence.evidence_id, data.details.evidence.evidence_id],
            ))
        for repo, data in pops.repos.items():
            merged = merged_in_period(data, pops.period, pops.branch)
            lists = data.pr_commits.value
            r = compare_fields(
                check_id=f"IPE-CM02-03/{repo}",
                population=f"Pull request commit listings, {repo}",
                description=d.ipe_checks[2].description,
                source_a=f"Pull request head commit ({data.pulls.evidence.evidence_id})",
                records_a={str(p.number): {"head": p.head_sha} for p in merged},
                source_b=f"Last commit in listing ({data.pr_commits.evidence.evidence_id})",
                records_b={str(p.number): {"head": lists[p.number][-1].sha
                                           if lists.get(p.number) else None} for p in merged},
                fields=[("head", "head")],
                evidence_refs=[data.pulls.evidence.evidence_id,
                               data.pr_commits.evidence.evidence_id],
            )
            r.check_type = CheckType.INTEGRITY
            out.append(r)
        return out

    # -------------------------------------------------------------- population
    def occurrences(self, pops: CM02Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=c.key, label=f"{c.repo} {c.ref} {c.title}", fields={
            "Repository": c.repo, "Type": c.kind, "Title": c.title, "Author": c.author,
            "Merged (UTC)": c.merged_at})
            for c in pops.changes]

    def population_tables(self, pops: CM02Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for c in pops.changes:
            authors = sorted({lg for lgs in pops.authors(c).values() for lg in lgs})
            approvals = pops.approvals(c)
            rows.append([c.repo, c.kind, c.ref, c.title, c.merged_at, ", ".join(authors),
                         ", ".join(sorted(r.reviewer for r in approvals)) or "(none)",
                         pops.merged_by(c) or "(unknown)"])
        ev_ids = [pops.idmap.evidence.evidence_id]
        for d in pops.repos.values():
            ev_ids += [d.pulls.evidence.evidence_id, d.commits.evidence.evidence_id,
                       d.details.evidence.evidence_id, d.reviews.evidence.evidence_id,
                       d.pr_commits.evidence.evidence_id]
        return [Table(
            title=f"Changes to production branches ({pops.branch}): authors, approvers, merger",
            columns=["Repository", "Type", "PR / commit", "Title", "Merged (UTC)",
                     "Authors (PR and commits)", "Approved by (latest review)", "Merged by"],
            rows=rows, evidence_ids=ev_ids,
            note=("Direct pushes have no pull request: the pusher deployed the change and "
                  "there is no review."))]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: CM02Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        c = pops.by_key[occurrence.key]
        authors = pops.authors(c)
        out: list[AttributeResult] = []
        d = pops.repos[c.repo]
        refs = (d.reviews.evidence.evidence_id, d.pr_commits.evidence.evidence_id)
        if "A" in attributes:
            out.append(self._test_self_approval(c, pops, authors, refs))
        if "B" in attributes:
            out.append(self._test_merger(c, pops, authors))
        if "C" in attributes:
            out.append(self._test_independent(c, pops, authors, refs))
        return out

    def _test_self_approval(self, c: Change, pops: CM02Populations,
                            authors: dict[str, list[str]],
                            refs: tuple[str, ...]) -> AttributeResult:
        if c.kind == DIRECT_PUSH:
            return AttributeResult("A", Result.NA, "Direct push: no pull request and no "
                                   "approvals (see B and C).", evidence_refs=refs)
        approvals = pops.approvals(c)
        if not approvals:
            return AttributeResult("A", Result.NA, "No approvals on the pull request (see C).",
                                   evidence_refs=refs)
        selfish = [r for r in approvals if pops.person(r.reviewer) in authors]
        names = ", ".join(sorted(r.reviewer for r in approvals))
        if selfish:
            who = []
            for r in selfish:
                role = ("pull request author" if pops.person(r.reviewer) == pops.person(c.author)
                        else "author of commits in the pull request")
                who.append(f"{r.reviewer} ({role})")
            return AttributeResult("A", Result.EXCEPTION,
                                   f"Approved by {names}; {', '.join(who)} approved code they "
                                   "wrote.", evidence_refs=refs)
        return AttributeResult("A", Result.PASS, f"Approved by {names}; none of them authored "
                               f"the change ({', '.join(sorted(authors_logins(authors)))}).",
                               evidence_refs=refs)

    def _test_merger(self, c: Change, pops: CM02Populations,
                     authors: dict[str, list[str]]) -> AttributeResult:
        d = pops.repos[c.repo]
        merger = pops.merged_by(c)
        if c.kind == DIRECT_PUSH:
            return AttributeResult("B", Result.EXCEPTION,
                                   f"Commit {c.ref} was pushed directly to {pops.branch} by "
                                   f"{merger}, its author: deployed without a pull request.",
                                   evidence_refs=(d.commits.evidence.evidence_id,))
        refs = (d.details.evidence.evidence_id, d.pr_commits.evidence.evidence_id)
        if merger is None:
            return AttributeResult("B", Result.EXCEPTION, "merged_by not recorded; the merger "
                                   "cannot be identified.", evidence_refs=refs)
        if pops.person(merger) in authors:
            return AttributeResult("B", Result.EXCEPTION,
                                   f"Merged {fmt_utc(c.merged_at)} by {merger}, who authored "
                                   "the change.", evidence_refs=refs)
        return AttributeResult("B", Result.PASS,
                               f"Merged {fmt_utc(c.merged_at)} by {merger}; authors: "
                               f"{', '.join(sorted(authors_logins(authors)))}.",
                               evidence_refs=refs)

    def _test_independent(self, c: Change, pops: CM02Populations,
                          authors: dict[str, list[str]],
                          refs: tuple[str, ...]) -> AttributeResult:
        if c.kind == DIRECT_PUSH:
            return AttributeResult("C", Result.EXCEPTION, "Pushed directly without a pull "
                                   "request: no approval.", evidence_refs=refs)
        independent = [r for r in pops.approvals(c) if pops.person(r.reviewer) not in authors]
        if not independent:
            return AttributeResult("C", Result.EXCEPTION, "No approval by anyone other than the "
                                   "authors.", evidence_refs=refs)
        good = [r for r in independent if r.commit_id == c.tested_sha
                and r.submitted_at is not None and r.submitted_at < c.merged_at]
        if good:
            r = good[0]
            assert r.submitted_at
            return AttributeResult("C", Result.PASS,
                                   f"Approved by {r.reviewer} at {fmt_utc(r.submitted_at)} on "
                                   f"the final commit {c.tested_sha[:7]}; merged "
                                   f"{fmt_utc(c.merged_at)}.", evidence_refs=refs)
        stale = [r for r in independent if r.commit_id != c.tested_sha]
        if stale:
            r = stale[0]
            return AttributeResult("C", Result.EXCEPTION,
                                   f"The only independent approval ({r.reviewer}) was on commit "
                                   f"{r.commit_id[:7]}; the final commit {c.tested_sha[:7]} was "
                                   "pushed afterwards and never approved.", evidence_refs=refs)
        return AttributeResult("C", Result.EXCEPTION, "Independent approval submitted after the "
                               "merge.", evidence_refs=refs)


def authors_logins(authors: dict[str, list[str]]) -> list[str]:
    return [lg for lgs in authors.values() for lg in lgs]
