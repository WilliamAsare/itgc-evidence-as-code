"""CM-04 Emergency changes."""

from __future__ import annotations

import re
from dataclasses import dataclass
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    ChangeTicket,
    Employee,
    IdentityLink,
    Repository,
    Review,
)
from itgc.controls._shared.changes import (
    DIRECT_PUSH,
    TICKET_RE,
    Change,
    RepoHistory,
    branch_history_check,
    build_changes,
    collect_history,
    fmt_utc,
    latest_states,
    merged_in_period,
    ticket_pattern,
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
    from itgc.engine.calendar import BusinessCalendar
    from itgc.engine.context import RunContext

EMERGENCY = "Emergency"
NOT_IMPLEMENTED = {"Rejected", "Cancelled"}


@dataclass
class RepoReviews(RepoHistory):
    reviews: Sourced[dict[int, list[Review]]]


@dataclass
class CM04Populations:
    repositories: Sourced[list[Repository]]
    repos: dict[str, RepoReviews]
    tickets: Sourced[list[ChangeTicket]]
    roster: Sourced[list[Employee]]
    idmap: Sourced[list[IdentityLink]]
    period: AuditPeriod
    branch: str
    sla_days: int
    ticket_re: re.Pattern[str] = TICKET_RE

    @cached_property
    def changes(self) -> list[Change]:
        return build_changes(self.repos, self.period, self.branch, self.ticket_re)

    @cached_property
    def ticket_index(self) -> dict[str, ChangeTicket]:
        return {t.ticket_id.upper(): t for t in self.tickets.value}

    def ticket_for(self, c: Change) -> ChangeTicket | None:
        return next((self.ticket_index[t] for t in c.ticket_refs if t in self.ticket_index),
                    None)

    @cached_property
    def _people(self) -> dict[str, str]:
        return {ln.github_login.lower(): ln.emp_id for ln in self.idmap.value if ln.github_login}

    def person(self, login: str) -> str:
        return self._people.get(login.lower(), f"login:{login.lower()}")

    def login_email(self, login: str) -> str | None:
        emps = {e.emp_id: e.email.lower() for e in self.roster.value}
        return emps.get(self._people.get(login.lower(), ""))

    def prior_approval(self, c: Change) -> Review | None:
        """An approving review by someone other than the author, submitted before the merge."""
        if c.kind == DIRECT_PUSH or c.number is None:
            return None
        reviews = self.repos[c.repo].reviews.value.get(c.number, [])
        return next((r for r in latest_states(reviews).values()
                     if r.state == "APPROVED" and r.submitted_at is not None
                     and r.submitted_at < c.merged_at
                     and self.person(r.reviewer) != self.person(c.author)), None)

    def basis(self, c: Change) -> list[str]:
        out = []
        t = self.ticket_for(c)
        if t and t.change_type == EMERGENCY:
            out.append("Emergency ticket")
        if c.kind == DIRECT_PUSH:
            out.append("Direct push")
        elif self.prior_approval(c) is None:
            out.append("No approval before merge")
        return out

    @cached_property
    def population(self) -> list[Change]:
        return [c for c in self.changes if self.basis(c)]

    @cached_property
    def by_key(self) -> dict[str, Change]:
        return {c.key: c for c in self.population}


@register_control
class CM04EmergencyChanges(Control[CM04Populations]):
    requires = ("code_host", "change_tickets", "hr", "identity_map")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> CM04Populations:
        assert sources.code_host and sources.change_tickets and sources.hr and sources.identity_map
        gh, cfg = sources.code_host, ctx.config
        period, branch = cfg.period, cfg.github.production_branch
        repos: dict[str, RepoReviews] = {}
        for repo in cfg.github.production_repos:
            h = collect_history(gh, cfg, repo)
            numbers = [p.number for p in merged_in_period(h, period, branch)]
            repos[repo] = RepoReviews(h.name, h.pulls, h.commits, h.commit_pulls,
                                      gh.pull_reviews(repo, numbers))
        return CM04Populations(
            repositories=gh.repositories(), repos=repos,
            tickets=sources.change_tickets.tickets(), roster=sources.hr.roster(),
            idmap=sources.identity_map.links(), period=period, branch=branch,
            sla_days=cfg.sla.emergency_change_approval_business_days,
            ticket_re=ticket_pattern(cfg.ticket_key_prefixes()))

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: CM04Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        out = [branch_history_check(f"IPE-CM04-01/{repo}", d.ipe_checks[0].description, data,
                                    pops.period, pops.branch)
               for repo, data in pops.repos.items()]
        out.append(self._ipe_emergency_tickets(pops))
        out.append(ticket_export_integrity(
            "IPE-CM04-03", "Change ticket export", d.ipe_checks[2].description, pops.tickets,
            lambda t: t.ticket_id, lambda t: t.approved_by_email, lambda t: t.approved_at,
            pops.period.start, pops.period.end))
        return out

    def _ipe_emergency_tickets(self, pops: CM04Populations) -> IPECheckResult:
        ev = pops.tickets.evidence.evidence_id
        exported = {t.ticket_id.upper(): t for t in pops.tickets.value
                    if t.change_type == EMERGENCY and t.repository in pops.repos
                    and pops.period.contains(t.created_at.date())}
        linked: dict[str, Change] = {}
        for c in pops.population:
            t = pops.ticket_for(c)
            if t and t.change_type == EMERGENCY:
                linked.setdefault(t.ticket_id.upper(), c)

        def explain(key: str, side: str) -> str:
            t = pops.ticket_index.get(key)
            if key in exported and t and t.status in NOT_IMPLEMENTED:
                return f"Ticket status {t.status}: no change was deployed."
            if key in linked and t and not pops.period.contains(t.created_at.date()):
                return "Ticket created before the period for a change merged in it."
            return ""

        def detail(key: str, side: str) -> str:
            t = pops.ticket_index.get(key)
            c = linked.get(key)
            text = f"{t.summary} ({t.status})" if t else ""
            return f"{text}; change {c.key}" if c else text

        return reconcile_keys(
            check_id="IPE-CM04-02",
            population="Emergency changes",
            description=self.definition.ipe_checks[1].description,
            source_a=f"Emergency tickets for in-scope repositories created in the period ({ev})",
            keys_a=sorted(exported),
            source_b="Emergency tickets referenced by changes on the production branch",
            keys_b=sorted(linked),
            only_in_a_label="Emergency ticket with no change on the production branch",
            only_in_b_label="Referenced emergency ticket outside the export window",
            explain=explain, detail=detail,
            evidence_refs=[ev, *[d.pulls.evidence.evidence_id for d in pops.repos.values()]],
            alternative_procedures=list(self.definition.ipe_checks[1].alternative_procedures))

    # -------------------------------------------------------------- population
    def occurrences(self, pops: CM04Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=c.key, label=f"{c.repo} {c.ref} {c.title}", fields={
            "Repository": c.repo, "Type": c.kind, "Title": c.title, "Author": c.author,
            "Merged (UTC)": c.merged_at, "Basis": "; ".join(pops.basis(c))})
            for c in pops.population]

    def population_tables(self, pops: CM04Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for c in pops.population:
            t = pops.ticket_for(c)
            rows.append([c.repo, c.kind, c.ref, c.title, c.author, c.merged_at,
                         "; ".join(pops.basis(c)), t.ticket_id if t else "(none)",
                         t.change_type if t else "", t.approved_by_email if t else "",
                         t.approved_at if t else None,
                         (t.emergency_reason or "(blank)") if t else ""])
        ev_ids = [pops.tickets.evidence.evidence_id]
        for d in pops.repos.values():
            ev_ids += [d.pulls.evidence.evidence_id, d.commits.evidence.evidence_id,
                       d.reviews.evidence.evidence_id]
        n = len(pops.changes)
        return [Table(
            title="Emergency changes and changes deployed without prior approval",
            columns=["Repository", "Type", "PR / commit", "Title", "Author", "Merged (UTC)",
                     "Basis for inclusion", "Ticket", "Change type", "Approved by",
                     "Approved at (UTC)", "Emergency reason"],
            rows=rows, evidence_ids=ev_ids,
            note=(f"Selected from {n} changes to {pops.branch} in the period (CM-01 "
                  f"population); the other {n - len(pops.population)} had a non-emergency "
                  "ticket and an approving review by someone other than the author before "
                  "the merge."))]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: CM04Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        c = pops.by_key[occurrence.key]
        t = pops.ticket_for(c)
        d = pops.repos[c.repo]
        refs = (d.pulls.evidence.evidence_id if c.kind != DIRECT_PUSH
                else d.commits.evidence.evidence_id, pops.tickets.evidence.evidence_id)
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._approval(c, t, pops, ctx.calendar, refs))
        if "B" in attributes:
            out.append(self._reason(c, t, refs))
        return out

    def _approval(self, c: Change, t: ChangeTicket | None, pops: CM04Populations,
                  cal: BusinessCalendar, refs: tuple[str, ...]) -> AttributeResult:
        def exc(text: str) -> AttributeResult:
            return AttributeResult("A", Result.EXCEPTION, text, evidence_refs=refs)
        if t is None:
            missing = (f"references {', '.join(c.ticket_refs)}, not in the ticket export"
                       if c.ticket_refs else "references no change ticket")
            return exc(f"{c.kind} {c.ref} {missing}: no approval before or after deployment "
                       f"({fmt_utc(c.merged_at)}).")
        if t.status in NOT_IMPLEMENTED:
            return exc(f"Ticket {t.ticket_id} has status {t.status}, but the change was "
                       f"deployed {fmt_utc(c.merged_at)}.")
        if not t.approved_by_email or not t.approved_at:
            return exc(f"Ticket {t.ticket_id} has no recorded approval; deployed "
                       f"{fmt_utc(c.merged_at)}.")
        author = pops.login_email(c.author)
        if author and t.approved_by_email.lower() == author:
            return exc(f"Ticket {t.ticket_id} was approved by the change author "
                       f"({c.author}, {author}).")
        days = cal.business_days_between(c.merged_at.date(), t.approved_at.date())
        text = (f"Ticket {t.ticket_id} approved by {t.approved_by_email} at "
                f"{fmt_utc(t.approved_at)}; deployed {fmt_utc(c.merged_at)}")
        if t.approved_at < c.merged_at:
            return AttributeResult("A", Result.PASS, text + " (approved before deployment).",
                                   evidence_refs=refs)
        if days > pops.sla_days:
            return exc(text + f": {days} business days after deployment; SLA "
                       f"{pops.sla_days}.")
        return AttributeResult("A", Result.PASS, text + f": {days} business day(s) after "
                               f"deployment, within the SLA of {pops.sla_days}.",
                               evidence_refs=refs)

    def _reason(self, c: Change, t: ChangeTicket | None,
                refs: tuple[str, ...]) -> AttributeResult:
        if t is None:
            return AttributeResult("B", Result.EXCEPTION, "No change ticket, so no reason is "
                                   "recorded for deploying outside the normal process.",
                                   evidence_refs=refs)
        if t.change_type != EMERGENCY:
            return AttributeResult("B", Result.EXCEPTION,
                                   f"Ticket {t.ticket_id} is classified {t.change_type}, but the "
                                   "change was deployed without prior approval; it was not "
                                   "declared or justified as an emergency.", evidence_refs=refs)
        if not (t.emergency_reason or "").strip():
            return AttributeResult("B", Result.EXCEPTION,
                                   f"Emergency ticket {t.ticket_id} records no reason.",
                                   evidence_refs=refs)
        return AttributeResult("B", Result.PASS,
                               f"Emergency ticket {t.ticket_id}: {t.emergency_reason}",
                               evidence_refs=refs)
