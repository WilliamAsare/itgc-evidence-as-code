"""Change population shared by the change management controls (CM-01, CM-02, CM-04).

The population is every change that reached the production branch in the period:
pull requests merged into it, plus commits pushed to it without a pull request. It
is built from the branch history and reconciled to merged pull requests, so a change
that bypassed the pull request process is included rather than silently missed.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, time
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import Commit, PullRequest, Repository, Review
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.models import IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.capabilities import CodeHost
    from itgc.config import AuditPeriod, RunConfig

def ticket_pattern(prefixes: list[str]) -> re.Pattern[str]:
    """Ticket IDs such as CHG-123 for the given key prefixes (Jira project keys)."""
    keys = "|".join(re.escape(p) for p in sorted(set(prefixes), key=lambda k: (-len(k), k)))
    return re.compile(rf"\b((?:{keys})-\d+)\b", re.IGNORECASE)


TICKET_RE = ticket_pattern(["CHG"])
PULL_REQUEST = "Pull request"
DIRECT_PUSH = "Direct push"


def fmt_utc(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


@dataclass(frozen=True)
class Change:
    key: str
    repo: str
    kind: str  # PULL_REQUEST or DIRECT_PUSH
    ref: str  # "#123" or short sha
    number: int | None  # pull request number
    title: str
    author: str
    merged_at: datetime
    branch_sha: str  # commit on the production branch
    tested_sha: str  # commit CI ran on (PR head, or the pushed commit)
    ticket_text: str  # where ticket IDs are searched
    pusher: str | None = None  # direct pushes: the committer
    ticket_re: re.Pattern[str] = field(default=TICKET_RE, compare=False, repr=False)

    @property
    def ticket_refs(self) -> list[str]:
        seen: list[str] = []
        for t in self.ticket_re.findall(self.ticket_text):
            if t.upper() not in seen:
                seen.append(t.upper())
        return seen


@dataclass
class RepoHistory:
    name: str
    pulls: Sourced[list[PullRequest]]
    commits: Sourced[list[Commit]]
    commit_pulls: Sourced[dict[str, list[int]]] | None


def period_window(period: AuditPeriod) -> tuple[datetime, datetime]:
    since = datetime.combine(period.start, time.min, tzinfo=UTC)
    until = datetime.combine(period.end, time.max, tzinfo=UTC).replace(microsecond=0)
    return since, until


def merged_in_period(h: RepoHistory, period: AuditPeriod, branch: str) -> list[PullRequest]:
    return [p for p in h.pulls.value
            if p.merged_at and p.base_ref == branch and period.contains(p.merged_at.date())]


def direct_push_shas(h: RepoHistory, period: AuditPeriod, branch: str) -> list[str]:
    merge_shas = {p.merge_commit_sha for p in merged_in_period(h, period, branch)}
    assoc = h.commit_pulls.value if h.commit_pulls else {}
    return [c.sha for c in h.commits.value if c.sha not in merge_shas and not assoc.get(c.sha)]


def collect_history(gh: CodeHost, cfg: RunConfig, repo: str) -> RepoHistory:
    period, branch = cfg.period, cfg.github.production_branch
    since, until = period_window(period)
    pulls = gh.closed_pulls(repo, branch)
    commits = gh.branch_commits(repo, branch, since, until)
    partial = RepoHistory(repo, pulls, commits, None)
    merge_shas = {p.merge_commit_sha for p in merged_in_period(partial, period, branch)}
    unmatched = [c.sha for c in commits.value if c.sha not in merge_shas]
    assoc = gh.commit_pulls(repo, unmatched) if unmatched else None
    return RepoHistory(repo, pulls, commits, assoc)


def build_changes(histories: Mapping[str, RepoHistory], period: AuditPeriod,
                  branch: str, ticket_re: re.Pattern[str] = TICKET_RE) -> list[Change]:
    out: list[Change] = []
    for repo, h in histories.items():
        for p in merged_in_period(h, period, branch):
            assert p.merged_at
            out.append(Change(
                key=f"{repo}#{p.number}", repo=repo, kind=PULL_REQUEST, ref=f"#{p.number}",
                number=p.number, title=p.title, author=p.author, merged_at=p.merged_at,
                branch_sha=p.merge_commit_sha or "", tested_sha=p.head_sha,
                ticket_text=" ".join([p.title, p.head_ref, p.body]), ticket_re=ticket_re))
        direct = set(direct_push_shas(h, period, branch))
        for c in h.commits.value:
            if c.sha not in direct:
                continue
            out.append(Change(
                key=f"{repo}@{c.sha[:7]}", repo=repo, kind=DIRECT_PUSH, ref=c.sha[:7],
                number=None, title=c.message.splitlines()[0],
                author=c.author_login or "(unknown)", merged_at=c.committed_at,
                branch_sha=c.sha, tested_sha=c.sha, ticket_text=c.message,
                pusher=c.committer_login, ticket_re=ticket_re))
    return sorted(out, key=lambda c: c.key)


def branch_history_check(check_id: str, description: str, h: RepoHistory,
                         period: AuditPeriod, branch: str) -> IPECheckResult:
    """Commits on the production branch vs merge commits of PRs merged in the period."""
    merged = merged_in_period(h, period, branch)
    by_merge = {p.merge_commit_sha: p for p in merged if p.merge_commit_sha}
    commits = {c.sha: c for c in h.commits.value}
    assoc = h.commit_pulls.value if h.commit_pulls else {}

    def explain(sha: str, side: str) -> str:
        if side.startswith("Commit"):
            prs = assoc.get(sha)
            if prs:
                return f"Commit belongs to pull request #{', #'.join(map(str, prs))}."
            return ("Pushed directly without a pull request: added to the population "
                    "as its own change.")
        return ""

    def detail(sha: str, side: str) -> str:
        if sha in commits:
            c = commits[sha]
            return f"{c.message.splitlines()[0]} ({c.author_login}, {fmt_utc(c.committed_at)})"
        p = by_merge.get(sha)
        return f"PR #{p.number} {p.title}" if p else ""

    refs = [h.pulls.evidence.evidence_id, h.commits.evidence.evidence_id]
    if h.commit_pulls:
        refs.append(h.commit_pulls.evidence.evidence_id)
    return reconcile_keys(
        check_id=check_id,
        population=f"Changes to {h.name}:{branch}",
        description=description,
        source_a=f"Commits on {branch} in the period ({h.commits.evidence.evidence_id})",
        keys_a=list(commits),
        source_b=(f"Merge commits of pull requests merged in the period "
                  f"({h.pulls.evidence.evidence_id})"),
        keys_b=list(by_merge),
        only_in_a_label="Commit on branch, not a pull request merge",
        only_in_b_label="Pull request merge commit not on branch history",
        explain=explain,
        detail=detail,
        evidence_refs=refs,
    )


def repo_scope_check(check_id: str, description: str, repositories: Sourced[list[Repository]],
                     configured: list[str], topic: str) -> IPECheckResult:
    """Configured production repositories vs repositories tagged with the production topic."""
    ev = repositories.evidence
    tagged = [r.name for r in repositories.value if topic in r.topics and not r.archived]
    return reconcile_keys(
        check_id=check_id,
        population="In-scope repositories",
        description=description,
        source_a="Configured production repositories (run configuration)",
        keys_a=configured,
        source_b=f"GitHub repositories with topic '{topic}' ({ev.evidence_id})",
        keys_b=tagged,
        only_in_a_label="Configured, not tagged production (or not found)",
        only_in_b_label="Tagged production, not in scope",
        evidence_refs=[ev.evidence_id],
    )


def latest_states(reviews: list[Review]) -> dict[str, Review]:
    """Each reviewer's latest decisive review (comments do not change the state)."""
    out: dict[str, Review] = {}
    for r in sorted(reviews, key=lambda r: (r.submitted_at is None, r.submitted_at)):
        if r.state in ("APPROVED", "CHANGES_REQUESTED", "DISMISSED"):
            out[r.reviewer.lower()] = r
    return out
