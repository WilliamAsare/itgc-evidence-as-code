"""OP-04 Job scheduling changes."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    ChangeTicket,
    Employee,
    IdentityLink,
    ScheduledRule,
)
from itgc.controls._shared.failures import fmt_utc
from itgc.controls._shared.ipe_common import ticket_export_integrity
from itgc.controls.base import Control
from itgc.controls.op03_job_monitoring.control import CHANGE_EVENTS, RULE_TYPE, STATE_EVENTS
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.context import RunContext

GROUP_GAP = timedelta(minutes=30)  # calls by one person on one rule this close are one change
TICKET_BEFORE = timedelta(days=90)  # a ticket for the rule created this long before ...
TICKET_AFTER = timedelta(days=14)  # ... or this long after the change may document it
CLOSED_UNIMPLEMENTED = {"Rejected", "Cancelled"}


def rule_of(e: AuditEvent) -> str:
    named = e.targets(RULE_TYPE)
    if named:
        return named[0]
    req = e.request
    return str(req.get("name") or req.get("rule") or "(rule not named)")


@dataclass
class ScheduleChange:
    """One change to a schedule rule: the CloudTrail calls one person made on it together."""

    key: str
    rule: str
    actor: str
    events: list[AuditEvent]

    @property
    def at(self) -> datetime:
        return self.events[0].event_time

    @property
    def actions(self) -> str:
        return ", ".join(e.event_name for e in self.events)

    def describe(self) -> str:
        parts = []
        for e in self.events:
            req = e.request
            if e.event_name == "PutRule" and req.get("scheduleExpression"):
                parts.append(f"PutRule schedule {req['scheduleExpression']}")
            elif e.event_name == "PutTargets":
                arns = [str(t.get("arn", "")).rsplit(":", 1)[-1]
                        for t in req.get("targets") or [] if isinstance(t, dict)]
                parts.append(f"PutTargets {', '.join(arns) or '(targets not recorded)'}")
            else:
                parts.append(e.event_name)
        return "; ".join(parts)


def group_changes(events: list[AuditEvent]) -> list[ScheduleChange]:
    open_: dict[tuple[str, str], ScheduleChange] = {}
    out: list[ScheduleChange] = []
    for e in sorted(events, key=lambda e: e.event_time):
        if e.read_only or e.event_name not in CHANGE_EVENTS:
            continue
        k = (rule_of(e), e.actor)
        cur = open_.get(k)
        if cur is not None and e.event_time - cur.events[-1].event_time <= GROUP_GAP:
            cur.events.append(e)
            continue
        cur = ScheduleChange(f"{k[0]} {e.event_time.astimezone(UTC):%Y-%m-%d %H:%M}", k[0],
                             e.actor, [e])
        open_[k] = cur
        out.append(cur)
    return out


@dataclass
class OP04Populations:
    changes_log: Sourced[AuditLog]
    rules: Sourced[list[ScheduledRule]]
    tickets: Sourced[list[ChangeTicket]]
    idmap: Sourced[list[IdentityLink]]
    roster: Sourced[list[Employee]]
    period: AuditPeriod

    @cached_property
    def changes(self) -> dict[str, ScheduleChange]:
        return {c.key: c for c in group_changes(self.changes_log.value.events)}

    @cached_property
    def rule_tickets(self) -> list[ChangeTicket]:
        """Tickets whose configuration item is a schedule rule (current or changed)."""
        names = {r.name.lower() for r in self.rules.value} | \
            {c.rule.lower() for c in self.changes.values()}
        return [t for t in self.tickets.value
                if t.configuration_item and t.configuration_item.lower() in names]

    def ticket_for(self, c: ScheduleChange) -> ChangeTicket | None:
        """The ticket approved for the rule most recently before the change; else the
        nearest ticket for the rule (approved late, or not approved)."""
        cands = [t for t in self.rule_tickets
                 if (t.configuration_item or "").lower() == c.rule.lower()
                 and t.status not in CLOSED_UNIMPLEMENTED
                 and c.at - TICKET_BEFORE <= t.created_at <= c.at + TICKET_AFTER]
        before = [t for t in cands if t.approved_at and t.approved_at <= c.at]
        if before:
            return max(before, key=lambda t: t.approved_at or t.created_at)
        return min(cands, key=lambda t: abs(t.created_at - c.at)) if cands else None

    @cached_property
    def emails(self) -> dict[str, str]:
        """IAM user name (lower case) -> employee email."""
        by_emp = {e.emp_id: e.email for e in self.roster.value}
        return {link.iam_user.lower(): by_emp[link.emp_id] for link in self.idmap.value
                if link.iam_user and link.emp_id in by_emp}


@register_control
class OP04JobSchedulingChanges(Control[OP04Populations]):
    requires = ("audit_log", "jobs", "change_tickets", "identity_map", "hr")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> OP04Populations:
        assert sources.audit_log and sources.jobs and sources.change_tickets
        assert sources.identity_map and sources.hr
        start = datetime.combine(ctx.config.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(ctx.config.period.end, time.max, tzinfo=UTC)
        return OP04Populations(
            changes_log=sources.audit_log.scheduler_changes(start, end),
            rules=sources.jobs.scheduled_rules(), tickets=sources.change_tickets.tickets(),
            idmap=sources.identity_map.links(), roster=sources.hr.roster(),
            period=ctx.config.period)

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: OP04Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition.ipe_checks[1]
        integrity = ticket_export_integrity(
            d.id, "Change ticket export", d.description, pops.tickets,
            lambda t: t.ticket_id, lambda t: t.approved_by_email, lambda t: t.approved_at,
            pops.period.start, pops.period.end)
        integrity.alternative_procedures = list(d.alternative_procedures)
        return [self._ipe_configuration(pops), integrity, self._ipe_tickets(pops),
                self._ipe_identities(pops)]

    def _result(self, i: int, population: str, a: str, b: str, na: int, nb: int,
                diffs: list[Difference], refs: list[str], ctype: CheckType) -> IPECheckResult:
        d = self.definition.ipe_checks[i]
        bad = {x.key for x in diffs if not x.explained}
        return IPECheckResult(
            check_id=d.id, population=population, check_type=ctype, description=d.description,
            source_a=a, source_b=b, count_a=na, count_b=nb, matched=min(na, nb) - len(bad),
            differences=diffs, evidence_refs=refs,
            alternative_procedures=list(d.alternative_procedures))

    def _ipe_configuration(self, pops: OP04Populations) -> IPECheckResult:
        log = pops.changes_log.value
        diffs: list[Difference] = []
        if not log.covers_query:
            diffs.append(Difference("CloudTrail coverage", "History does not cover the period",
                                    f"history from {log.coverage_start:%Y-%m-%d}"))
        rules = {r.name: r for r in pops.rules.value}
        changed = sorted({c.rule for c in pops.changes.values()})
        agree = 0
        for name in changed:
            events = [e for c in pops.changes.values() if c.rule == name for e in c.events]
            issues = self._disagreements(rules.get(name), events)
            diffs += [Difference(name, side, detail) for side, detail in issues]
            agree += not issues
        ev = pops.changes_log.evidence.evidence_id
        return self._result(
            0, "Schedule rule changes in the period",
            f"Rules changed per CloudTrail ({ev})",
            f"Rules agreeing to their configuration at extraction "
            f"({pops.rules.evidence.evidence_id})", len(changed), agree, diffs,
            [ev, pops.rules.evidence.evidence_id], CheckType.COMPLETENESS)

    @staticmethod
    def _disagreements(rule: ScheduledRule | None, events: list[AuditEvent]
                       ) -> list[tuple[str, str]]:
        last = {n: max((e for e in events if e.event_name in names),
                       key=lambda e: e.event_time, default=None)
                for n, names in (("put", {"PutRule"}), ("state", STATE_EVENTS),
                                 ("targets", {"PutTargets"}), ("delete", {"DeleteRule"}))}
        if rule is None:
            if last["delete"] is None:
                return [("Changed rule not found", "not in ListRules and no DeleteRule "
                                                   "recorded")]
            return []
        out = []
        deleted = last["delete"]
        if deleted is not None and all(e.event_time <= deleted.event_time for e in events
                                       if e.event_name == "PutRule"):
            out.append(("Deleted rule still exists", f"DeleteRule {fmt_utc(deleted.event_time)}"))
        put = last["put"]
        if put is not None:
            req = put.request
            if req.get("scheduleExpression") and req["scheduleExpression"] != rule.schedule:
                out.append(("Schedule differs from the last change",
                            f"PutRule set {req['scheduleExpression']}; now {rule.schedule}"))
        st = last["state"]
        if st is not None and (st.event_name == "EnableRule") != rule.enabled:
            out.append(("State differs from the last change",
                        f"{st.event_name} {fmt_utc(st.event_time)}; now {rule.state}"))
        tg = last["targets"]
        if tg is not None:
            arns = {str(t.get("arn", "")) for t in tg.request.get("targets") or []
                    if isinstance(t, dict)}
            if arns and not arns <= set(rule.targets):
                out.append(("Targets differ from the last change",
                            f"PutTargets set {', '.join(sorted(arns))}"))
        return out

    def _ipe_tickets(self, pops: OP04Populations) -> IPECheckResult:
        used = {t.ticket_id for c in pops.changes.values() if (t := pops.ticket_for(c))}
        start = datetime.combine(pops.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(pops.period.end, time.max, tzinfo=UTC)
        in_period = [t for t in pops.rule_tickets if start <= t.created_at <= end]
        diffs = []
        for t in in_period:
            if t.ticket_id in used:
                continue
            diffs.append(Difference(
                t.ticket_id, "Ticket for a schedule rule, no change in CloudTrail",
                f"{t.configuration_item}: {t.summary} ({t.status})",
                f"Not implemented: ticket {t.status.lower()}."
                if t.status in CLOSED_UNIMPLEMENTED else ""))
        ev = pops.changes_log.evidence.evidence_id
        return self._result(
            2, "Change tickets for schedule rules",
            f"Tickets naming a schedule rule, created in the period "
            f"({pops.tickets.evidence.evidence_id})",
            f"Changes in CloudTrail ({ev})", len(in_period), len(pops.changes), diffs,
            [pops.tickets.evidence.evidence_id, ev], CheckType.COMPLETENESS)

    def _ipe_identities(self, pops: OP04Populations) -> IPECheckResult:
        actors = sorted({c.actor for c in pops.changes.values()})
        diffs = [Difference(a, "User not mapped to an employee",
                            "not in the identity map, or its employee is not in the roster")
                 for a in actors if a.lower() not in pops.emails]
        refs = [pops.changes_log.evidence.evidence_id, pops.idmap.evidence.evidence_id,
                pops.roster.evidence.evidence_id]
        return self._result(
            3, "Users who changed schedule rules",
            f"CloudTrail users ({pops.changes_log.evidence.evidence_id})",
            f"Identity map and HR roster ({pops.idmap.evidence.evidence_id}, "
            f"{pops.roster.evidence.evidence_id})", len(actors), len(actors) - len(diffs),
            diffs, refs, CheckType.ACCURACY)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: OP04Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=c.key, label=f"{c.rule}: {c.actions} {fmt_utc(c.at)}",
                           fields={"Rule": c.rule, "Change": c.describe(), "Made by": c.actor,
                                   "Time (UTC)": c.at})
                for c in pops.changes.values()]

    def population_tables(self, pops: OP04Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for c in sorted(pops.changes.values(), key=lambda c: c.at):
            t = pops.ticket_for(c)
            rows.append([c.rule, c.at, c.describe(), c.actor,
                         pops.emails.get(c.actor.lower(), "(not mapped)"),
                         t.ticket_id if t else "(none)", t.approved_by_email if t else None,
                         t.approved_at if t else None])
        tickets = [[t.ticket_id, t.configuration_item, t.summary, t.change_type, t.status,
                    t.approved_by_email, t.approved_at] for t in pops.rule_tickets]
        return [
            Table(title="Schedule rule changes and their tickets",
                  columns=["Rule", "Time (UTC)", "Change", "CloudTrail user", "Employee",
                           "Ticket", "Approver", "Approved (UTC)"],
                  rows=rows, evidence_ids=[pops.changes_log.evidence.evidence_id,
                                           pops.tickets.evidence.evidence_id,
                                           pops.idmap.evidence.evidence_id]),
            Table(title="Change tickets for schedule rules",
                  columns=["Ticket", "Rule", "Summary", "Type", "Status", "Approver",
                           "Approved (UTC)"],
                  rows=tickets, evidence_ids=[pops.tickets.evidence.evidence_id]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: OP04Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        c = pops.changes[occurrence.key]
        t = pops.ticket_for(c)
        refs = (pops.changes_log.evidence.evidence_id, pops.tickets.evidence.evidence_id)
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._approved(c, t, refs))
        if "B" in attributes:
            out.append(self._independent(c, t, pops, (*refs, pops.idmap.evidence.evidence_id,
                                                      pops.roster.evidence.evidence_id)))
        return out

    @staticmethod
    def _approved(c: ScheduleChange, t: ChangeTicket | None,
                  refs: tuple[str, ...]) -> AttributeResult:
        what = f"{c.describe()} by {c.actor} at {fmt_utc(c.at)}"
        if t is None:
            return AttributeResult("A", Result.EXCEPTION, f"{what}: no change ticket names "
                                   f"{c.rule}.", evidence_refs=refs)
        if t.approved_at is None:
            return AttributeResult("A", Result.EXCEPTION, f"{what}: {t.ticket_id} is not "
                                   f"approved (status {t.status}).", evidence_refs=refs)
        if t.approved_at > c.at:
            return AttributeResult("A", Result.EXCEPTION, f"{what}: {t.ticket_id} "
                                   f"({t.change_type}) was approved by {t.approved_by_email} "
                                   f"on {fmt_utc(t.approved_at)}, after the change.",
                                   evidence_refs=refs)
        return AttributeResult("A", Result.PASS, f"{t.ticket_id} ({t.change_type}, "
                               f"{t.summary}) approved by {t.approved_by_email} on "
                               f"{fmt_utc(t.approved_at)}, before the change at "
                               f"{fmt_utc(c.at)}.", evidence_refs=refs)

    @staticmethod
    def _independent(c: ScheduleChange, t: ChangeTicket | None, pops: OP04Populations,
                     refs: tuple[str, ...]) -> AttributeResult:
        if t is None or not t.approved_by_email:
            return AttributeResult("B", Result.NA, "No approval to assess (see A).",
                                   evidence_refs=refs)
        maker = pops.emails.get(c.actor.lower())
        if maker is None:
            return AttributeResult("B", Result.EXCEPTION, f"Made by CloudTrail user "
                                   f"{c.actor}, who is not mapped to an employee; "
                                   "independence cannot be confirmed.", evidence_refs=refs)
        if maker.lower() == t.approved_by_email.lower():
            return AttributeResult("B", Result.EXCEPTION, f"{t.ticket_id} was approved by "
                                   f"{t.approved_by_email}, who made the change ({c.actor}).",
                                   evidence_refs=refs)
        return AttributeResult("B", Result.PASS, f"Made by {maker} ({c.actor}); approved by "
                               f"{t.approved_by_email}.", evidence_refs=refs)
