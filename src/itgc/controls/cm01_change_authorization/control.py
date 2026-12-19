"""CM-01 Change authorization and testing."""

from __future__ import annotations

from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    ChangeTicket,
    CheckRun,
    Employee,
    IdentityLink,
    PullRequest,
    Repository,
)
from itgc.controls._shared.changes import (
    PULL_REQUEST,
    Change,
    RepoHistory,
    branch_history_check,
    build_changes,
    collect_history,
    direct_push_shas,
    fmt_utc,
    merged_in_period,
)
from itgc.controls._shared.ipe_common import ticket_export_integrity
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.models import IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.context import RunContext

FAILED = {"failure", "cancelled", "timed_out", "action_required", "startup_failure", "stale"}
CLOSED_UNAPPROVED = {"Rejected", "Cancelled"}


@dataclass
class RepoData(RepoHistory):
    checks: Sourced[dict[str, list[CheckRun]]]


@dataclass
class CM01Populations:
    repositories: Sourced[list[Repository]]
    repos: dict[str, RepoData]
    tickets: Sourced[list[ChangeTicket]]
    roster: Sourced[list[Employee]]
    idmap: Sourced[list[IdentityLink]]
    period: AuditPeriod
    configured_repos: list[str]
    production_topic: str
    branch: str

    def merged_in_period(self, repo: str) -> list[PullRequest]:
        return merged_in_period(self.repos[repo], self.period, self.branch)

    @cached_property
    def changes(self) -> list[Change]:
        return build_changes(self.repos, self.period, self.branch)

    @cached_property
    def by_key(self) -> dict[str, Change]:
        return {c.key: c for c in self.changes}

    @cached_property
    def ticket_index(self) -> dict[str, ChangeTicket]:
        return {t.ticket_id.upper(): t for t in self.tickets.value}

    def login_email(self, login: str) -> str | None:
        emps = {e.emp_id: e for e in self.roster.value}
        for ln in self.idmap.value:
            if (ln.github_login or "").lower() == login.lower() and ln.emp_id in emps:
                return emps[ln.emp_id].email.lower()
        return None

    def ticket_for(self, c: Change) -> ChangeTicket | None:
        return next((self.ticket_index[t] for t in c.ticket_refs if t in self.ticket_index),
                    None)


@register_control
class CM01ChangeAuthorization(Control[CM01Populations]):
    requires = ("code_host", "change_tickets", "hr", "identity_map")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> CM01Populations:
        assert sources.code_host and sources.change_tickets and sources.hr and sources.identity_map
        gh, cfg = sources.code_host, ctx.config
        period, branch = cfg.period, cfg.github.production_branch
        repos: dict[str, RepoData] = {}
        for repo in cfg.github.production_repos:
            h = collect_history(gh, cfg, repo)
            tested = ([p.head_sha for p in merged_in_period(h, period, branch)]
                      + direct_push_shas(h, period, branch))
            repos[repo] = RepoData(h.name, h.pulls, h.commits, h.commit_pulls,
                                   gh.check_runs(repo, tested))
        return CM01Populations(
            repositories=gh.repositories(),
            repos=repos,
            tickets=sources.change_tickets.tickets(),
            roster=sources.hr.roster(),
            idmap=sources.identity_map.links(),
            period=period,
            configured_repos=list(cfg.github.production_repos),
            production_topic=cfg.github.production_topic,
            branch=branch,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: CM01Populations, ctx: RunContext) -> list[IPECheckResult]:
        results = [self._ipe_repo_scope(pops)]
        results += [self._ipe_branch_history(pops, r) for r in pops.repos]
        results.append(self._ipe_ticket_extract(pops))
        return results

    def _ipe_repo_scope(self, pops: CM01Populations) -> IPECheckResult:
        ev = pops.repositories.evidence
        tagged = [r.name for r in pops.repositories.value
                  if pops.production_topic in r.topics and not r.archived]
        return reconcile_keys(
            check_id="IPE-CM01-01",
            population="In-scope repositories",
            description=self.definition.ipe_checks[0].description,
            source_a="Configured production repositories (run configuration)",
            keys_a=pops.configured_repos,
            source_b=f"GitHub repositories with topic '{pops.production_topic}' ({ev.evidence_id})",
            keys_b=tagged,
            only_in_a_label="Configured, not tagged production (or not found)",
            only_in_b_label="Tagged production, not in scope",
            evidence_refs=[ev.evidence_id],
        )

    def _ipe_branch_history(self, pops: CM01Populations, repo: str) -> IPECheckResult:
        return branch_history_check(f"IPE-CM01-02/{repo}",
                                    self.definition.ipe_checks[1].description,
                                    pops.repos[repo], pops.period, pops.branch)

    def _ipe_ticket_extract(self, pops: CM01Populations) -> IPECheckResult:
        return ticket_export_integrity(
            "IPE-CM01-03", "Change ticket export", self.definition.ipe_checks[2].description,
            pops.tickets, lambda t: t.ticket_id, lambda t: t.approved_by_email,
            lambda t: t.approved_at, pops.period.start, pops.period.end)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: CM01Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=c.key, label=f"{c.repo} {c.ref} {c.title}", fields={
            "Repository": c.repo, "Type": c.kind, "Title": c.title, "Author": c.author,
            "Merged (UTC)": c.merged_at})
            for c in pops.changes]

    def population_tables(self, pops: CM01Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for c in pops.changes:
            t = pops.ticket_for(c)
            runs = pops.repos[c.repo].checks.value.get(c.tested_sha, [])
            rows.append([c.repo, c.kind, c.ref, c.title, c.author, c.merged_at,
                         ", ".join(c.ticket_refs) or "(none)",
                         t.change_type if t else "", t.approved_by_email if t else "",
                         t.approved_at if t else None,
                         ", ".join(f"{r.name}:{r.conclusion}" for r in runs) or "(none)"])
        ev_ids = [pops.tickets.evidence.evidence_id]
        for d in pops.repos.values():
            ev_ids += [d.pulls.evidence.evidence_id, d.commits.evidence.evidence_id,
                       d.checks.evidence.evidence_id]
        changes = Table(
            title=f"Changes to production branches ({pops.branch}) in the audit period",
            columns=["Repository", "Type", "PR / commit", "Title", "Author", "Merged (UTC)",
                     "Ticket reference", "Change type", "Approved by", "Approved at (UTC)",
                     "CI check runs"],
            rows=rows, evidence_ids=ev_ids)
        excluded = []
        for repo, d in pops.repos.items():
            for p in sorted(d.pulls.value, key=lambda p: p.number):
                if p.base_ref == pops.branch and p.merged_at and pops.period.contains(
                        p.merged_at.date()):
                    continue
                reason = ("Closed without merging" if not p.merged_at
                          else "Merged outside the audit period")
                excluded.append([repo, f"#{p.number}", p.title, p.merged_at, reason])
        excl = Table(
            title="Closed pull requests excluded from the population",
            columns=["Repository", "PR", "Title", "Merged (UTC)", "Reason"],
            rows=excluded,
            evidence_ids=[d.pulls.evidence.evidence_id for d in pops.repos.values()])
        repos = Table(
            title="GitHub repositories (scope)",
            columns=["Repository", "Topics", "Archived", "In scope"],
            rows=[[r.name, ", ".join(r.topics), "Yes" if r.archived else "No",
                   "Yes" if r.name in pops.configured_repos else "No"]
                  for r in sorted(pops.repositories.value, key=lambda r: r.name)],
            evidence_ids=[pops.repositories.evidence.evidence_id])
        return [changes, excl, repos]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: CM01Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        c = pops.by_key[occurrence.key]
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._test_ticket(c, pops))
        if "B" in attributes:
            out.append(self._test_testing(c, pops))
        if "C" in attributes:
            out.append(self._test_approval(c, pops))
        return out

    def _src_refs(self, c: Change, pops: CM01Populations) -> tuple[str, ...]:
        d = pops.repos[c.repo]
        return ((d.pulls.evidence.evidence_id if c.kind == PULL_REQUEST
                 else d.commits.evidence.evidence_id), pops.tickets.evidence.evidence_id)

    def _test_ticket(self, c: Change, pops: CM01Populations) -> AttributeResult:
        refs = self._src_refs(c, pops)
        where = ("pull request title, branch or description" if c.kind == PULL_REQUEST
                 else "commit message")
        if not c.ticket_refs:
            return AttributeResult("A", Result.EXCEPTION,
                                   f"{c.kind} {c.ref} ('{c.title}') references no change "
                                   f"ticket in its {where}.", evidence_refs=refs)
        t = pops.ticket_for(c)
        if t is None:
            return AttributeResult("A", Result.EXCEPTION,
                                   f"References {', '.join(c.ticket_refs)}, which is not in "
                                   "the change ticket export.", evidence_refs=refs)
        if t.status in CLOSED_UNAPPROVED:
            return AttributeResult("A", Result.EXCEPTION,
                                   f"Ticket {t.ticket_id} has status {t.status}; the change "
                                   "was deployed against a request that was not authorized.",
                                   evidence_refs=refs)
        return AttributeResult("A", Result.PASS,
                               f"Ticket {t.ticket_id} ({t.change_type}, '{t.summary}', status "
                               f"{t.status}) referenced in the {where}.", evidence_refs=refs)

    def _test_testing(self, c: Change, pops: CM01Populations) -> AttributeResult:
        checks = pops.repos[c.repo].checks
        ref = (checks.evidence.evidence_id,)
        runs = checks.value.get(c.tested_sha, [])
        if not runs:
            return AttributeResult("B", Result.EXCEPTION,
                                   f"No CI check runs recorded for commit {c.tested_sha[:7]}; "
                                   "no evidence the change was tested.", evidence_refs=ref)
        failed = [r for r in runs if r.status != "completed" or r.conclusion in FAILED]
        listing = ", ".join(f"{r.name} {r.conclusion or r.status}" for r in runs)
        if failed:
            return AttributeResult("B", Result.EXCEPTION,
                                   f"Merged with failing or incomplete checks on "
                                   f"{c.tested_sha[:7]}: {listing}.", evidence_refs=ref)
        if not any(r.conclusion == "success" for r in runs):
            return AttributeResult("B", Result.EXCEPTION,
                                   f"No check run succeeded on {c.tested_sha[:7]} ({listing}).",
                                   evidence_refs=ref)
        return AttributeResult("B", Result.PASS,
                               f"Check runs on {c.tested_sha[:7]}: {listing}.", evidence_refs=ref)

    def _test_approval(self, c: Change, pops: CM01Populations) -> AttributeResult:
        refs = self._src_refs(c, pops)
        t = pops.ticket_for(c)
        if t is None:
            return AttributeResult("C", Result.EXCEPTION,
                                   "No change ticket, so no evidence of approval before "
                                   f"deployment ({fmt_utc(c.merged_at)}).", evidence_refs=refs)
        if t.change_type == "Emergency":
            return AttributeResult("C", Result.NA,
                                   f"Ticket {t.ticket_id} is an emergency change; retrospective "
                                   "approval is tested under CM-04.", evidence_refs=refs)
        if not t.approved_by_email or not t.approved_at:
            return AttributeResult("C", Result.EXCEPTION,
                                   f"Ticket {t.ticket_id} has no recorded approval; deployed "
                                   f"{fmt_utc(c.merged_at)}.", evidence_refs=refs)
        issues = []
        if t.approved_at >= c.merged_at:
            issues.append(f"approved {fmt_utc(t.approved_at)}, after deployment at "
                          f"{fmt_utc(c.merged_at)}")
        author = pops.login_email(c.author)
        if author and t.approved_by_email.lower() == author:
            issues.append(f"approved by the change author ({c.author}, {author})")
        text = (f"Ticket {t.ticket_id} approved by {t.approved_by_email} at "
                f"{fmt_utc(t.approved_at)}; merged {fmt_utc(c.merged_at)}.")
        if issues:
            return AttributeResult("C", Result.EXCEPTION, text + " Exception: "
                                   + "; ".join(issues) + ".", evidence_refs=refs)
        return AttributeResult("C", Result.PASS, text, evidence_refs=refs)
