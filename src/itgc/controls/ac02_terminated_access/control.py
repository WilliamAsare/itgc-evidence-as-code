"""AC-02 Terminated user access removal."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    CredentialReport,
    CredentialStatus,
    DirectoryUser,
    Employee,
    HeadcountRollforward,
    IdentityLink,
    OrgMember,
)
from itgc.controls._shared.ipe_common import human_users_mapped, iam_users_vs_credential_report
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.context import RunContext

IAM_USER = "AWS::IAM::User"
DISABLE_EVENTS = {"DeleteLoginProfile", "DeleteAccessKey", "UpdateAccessKey"}


def day_start(d: date) -> datetime:
    return datetime.combine(d, time.min, tzinfo=UTC)


def iam_state(c: CredentialStatus | None) -> str:
    """'Deleted', 'Disabled' or 'Active' as at extraction."""
    if c is None:
        return "Deleted"
    if c.password_enabled or c.access_key_1_active or c.access_key_2_active:
        return "Active"
    return "Disabled"


def active_credentials(c: CredentialStatus) -> str:
    parts = []
    if c.password_enabled:
        parts.append("console password enabled")
    keys = int(c.access_key_1_active) + int(c.access_key_2_active)
    if keys:
        parts.append(f"{keys} active access key(s)")
    return ", ".join(parts)


@dataclass
class AC02Populations:
    roster: Sourced[list[Employee]]
    headcount: Sourced[list[HeadcountRollforward]]
    idmap: Sourced[list[IdentityLink]]
    users: Sourced[list[DirectoryUser]]
    creds: Sourced[CredentialReport]
    members: Sourced[list[OrgMember]]
    iam_changes: Sourced[AuditLog]
    activity: dict[str, Sourced[AuditLog]]
    period: AuditPeriod

    @cached_property
    def terminated(self) -> list[Employee]:
        return sorted((e for e in self.roster.value
                       if e.termination_date and self.period.contains(e.termination_date)),
                      key=lambda e: e.emp_id)

    @cached_property
    def employees(self) -> dict[str, Employee]:
        return {e.emp_id: e for e in self.roster.value}

    def iam_users_of(self, emp_id: str) -> list[str]:
        return sorted({ln.iam_user for ln in self.idmap.value
                       if ln.emp_id == emp_id and ln.iam_user})

    def github_logins_of(self, emp_id: str) -> list[str]:
        return sorted({ln.github_login for ln in self.idmap.value
                       if ln.emp_id == emp_id and ln.github_login})

    @cached_property
    def cred_by_user(self) -> dict[str, CredentialStatus]:
        return self.creds.value.users()

    @cached_property
    def member_logins(self) -> set[str]:
        return {m.login.lower() for m in self.members.value}

    def events_for(self, user: str, names: set[str]) -> list[AuditEvent]:
        return [e for e in self.iam_changes.value.events
                if e.event_name in names and user in e.targets(IAM_USER)]

    def removal_event(self, user: str) -> AuditEvent | None:
        """The event that removed access: DeleteUser, else the last disabling event."""
        state = iam_state(self.cred_by_user.get(user))
        if state == "Deleted":
            evs = self.events_for(user, {"DeleteUser"})
        elif state == "Disabled":
            evs = self.events_for(user, DISABLE_EVENTS)
        else:
            return None
        return evs[-1] if evs else None

    def activity_after(self, user: str, term: date) -> list[str]:
        """Activity after the termination date from CloudTrail and the credential report."""
        found: list[str] = []
        log = self.activity.get(user)
        if log:
            for e in log.value.events:
                if e.event_time.date() > term:
                    found.append(f"{e.event_time.strftime('%Y-%m-%d %H:%M')} UTC "
                                 f"{e.event_source.split('.')[0]}:{e.event_name}"
                                 + (f" (key {e.access_key_id})" if e.access_key_id else ""))
        c = self.cred_by_user.get(user)
        if c:
            for label, when in (("console sign-in", c.password_last_used),
                                ("access key 1 last used", c.access_key_1_last_used),
                                ("access key 2 last used", c.access_key_2_last_used)):
                if when and when.date() > term:
                    found.append(f"credential report: {label} {when.strftime('%Y-%m-%d %H:%M')}"
                                 " UTC")
        return found


@register_control
class AC02TerminatedAccess(Control[AC02Populations]):
    requires = ("identity", "audit_log", "code_host", "hr", "headcount", "identity_map")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC02Populations:
        assert (sources.identity and sources.audit_log and sources.code_host and sources.hr
                and sources.headcount and sources.identity_map)
        period = ctx.config.period
        end = ctx.started_at
        roster = sources.hr.roster()
        idmap = sources.identity_map.links()
        activity: dict[str, Sourced[AuditLog]] = {}
        for e in roster.value:
            if not (e.termination_date and period.contains(e.termination_date)):
                continue
            for ln in idmap.value:
                if ln.emp_id == e.emp_id and ln.iam_user and ln.iam_user not in activity:
                    activity[ln.iam_user] = sources.audit_log.activity_by(
                        ln.iam_user, day_start(e.termination_date), end)
        return AC02Populations(
            roster=roster,
            headcount=sources.headcount.rollforward(),
            idmap=idmap,
            users=sources.identity.users(),
            creds=sources.identity.credential_report(),
            members=sources.code_host.org_members(),
            iam_changes=sources.audit_log.identity_changes(day_start(period.start), end),
            activity=activity,
            period=period,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC02Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        return [
            self._ipe_headcount(pops),
            self._ipe_roster_integrity(pops),
            iam_users_vs_credential_report("IPE-AC02-03", d.ipe_checks[2].description,
                                           pops.users, pops.creds),
            human_users_mapped("IPE-AC02-04", d.ipe_checks[3].description, pops.users,
                               pops.idmap, pops.roster, lambda u: self._explain_gone(pops, u)),
            self._ipe_github_mapping(pops),
            self._ipe_log_coverage(pops),
        ]

    def _explain_gone(self, pops: AC02Populations, user: str) -> str:
        ev = pops.events_for(user, {"DeleteUser"})
        if ev:
            return (f"Deleted {ev[-1].event_time.date().isoformat()} by {ev[-1].actor} per "
                    f"CloudTrail ({pops.iam_changes.evidence.evidence_id}).")
        emp_ids = {ln.emp_id for ln in pops.idmap.value if ln.iam_user == user}
        terms = [pops.employees[i] for i in emp_ids
                 if i in pops.employees and pops.employees[i].termination_date]
        if terms:
            return (f"Employee {terms[0].emp_id} terminated {terms[0].termination_date} per HR "
                    f"roster ({pops.roster.evidence.evidence_id}); deletion predates the "
                    "CloudTrail window.")
        return ""

    def _ipe_headcount(self, pops: AC02Populations) -> IPECheckResult:
        p = pops.period
        roster = pops.roster.value
        derived = {
            "opening_headcount": sum(1 for e in roster if e.hire_date < p.start and (
                e.termination_date is None or e.termination_date >= p.start)),
            "hires": sum(1 for e in roster if p.contains(e.hire_date)),
            "terminations": len(pops.terminated),
            "closing_headcount": sum(1 for e in roster if e.hire_date <= p.end and (
                e.termination_date is None or e.termination_date > p.end)),
        }
        diffs: list[Difference] = []
        rows = [r for r in pops.headcount.value
                if r.period_start == p.start and r.period_end == p.end]
        reported: dict[str, int] = {}
        if not rows:
            diffs.append(Difference(key=p.label, side="No roll-forward for the audit period",
                                    detail="Payroll report does not cover the audit period"))
        else:
            r = rows[0]
            reported = {"opening_headcount": r.opening_headcount, "hires": r.hires,
                        "terminations": r.terminations, "closing_headcount": r.closing_headcount}
            foot = r.opening_headcount + r.hires - r.terminations
            if foot != r.closing_headcount:
                diffs.append(Difference(key="roll-forward", side="Roll-forward does not foot",
                                        detail=f"{r.opening_headcount} + {r.hires} - "
                                               f"{r.terminations} = {foot}, reported "
                                               f"{r.closing_headcount}"))
            for k, v in derived.items():
                if reported[k] != v:
                    diffs.append(Difference(key=k, side="Roster disagrees to payroll",
                                            detail=f"payroll {reported[k]}, roster {v}"))
        return IPECheckResult(
            check_id="IPE-AC02-01",
            population="HR terminations in period",
            check_type=CheckType.COMPLETENESS,
            description=self.definition.ipe_checks[0].description,
            source_a=f"HR worker roster ({pops.roster.evidence.evidence_id}), terminations "
                     f"dated {p.start} to {p.end}",
            source_b=f"Payroll headcount roll-forward ({pops.headcount.evidence.evidence_id})",
            count_a=derived["terminations"],
            count_b=reported.get("terminations", 0),
            matched=min(derived["terminations"], reported.get("terminations", 0)),
            differences=diffs,
            evidence_refs=[pops.roster.evidence.evidence_id, pops.headcount.evidence.evidence_id],
        )

    def _ipe_roster_integrity(self, pops: AC02Populations) -> IPECheckResult:
        roster = pops.roster.value
        diffs = [Difference(key=e.emp_id, side="Status disagrees to termination date",
                            detail=f"status {e.status}, termination date "
                                   f"{e.termination_date or 'blank'}")
                 for e in roster
                 if (e.status == "Terminated") != (e.termination_date is not None)]
        diffs += [Difference(key=k, side="Duplicate employee ID", detail=f"{n} rows")
                  for k, n in Counter(e.emp_id for e in roster).items() if n > 1]
        return IPECheckResult(
            check_id="IPE-AC02-02",
            population="HR worker roster",
            check_type=CheckType.INTEGRITY,
            description=self.definition.ipe_checks[1].description,
            source_a=f"Roster status ({pops.roster.evidence.evidence_id})",
            source_b=f"Roster termination date ({pops.roster.evidence.evidence_id})",
            count_a=len(roster),
            count_b=len(roster),
            matched=len(roster) - len({d.key for d in diffs}),
            differences=diffs,
            evidence_refs=[pops.roster.evidence.evidence_id],
        )

    def _ipe_github_mapping(self, pops: AC02Populations) -> IPECheckResult:
        mapped = [ln.github_login for ln in pops.idmap.value
                  if ln.github_login and ln.emp_id in pops.employees]
        return reconcile_keys(
            check_id="IPE-AC02-05",
            population="GitHub organization members",
            description=self.definition.ipe_checks[4].description,
            source_a=f"GitHub org members ({pops.members.evidence.evidence_id})",
            keys_a=[m.login for m in pops.members.value],
            source_b=(f"Identity correlation register ({pops.idmap.evidence.evidence_id}) "
                      f"joined to HR roster ({pops.roster.evidence.evidence_id})"),
            keys_b=mapped,
            only_in_a_label="Org member with no employee mapping",
            only_in_b_label="Mapped login, not a current member",
            explain=lambda _k, side: ("No current organization access; nothing to test."
                                      if side.startswith("Mapped login") else ""),
            evidence_refs=[pops.members.evidence.evidence_id, pops.idmap.evidence.evidence_id,
                           pops.roster.evidence.evidence_id],
        )

    def _ipe_log_coverage(self, pops: AC02Populations) -> IPECheckResult:
        logs = [pops.iam_changes, *pops.activity.values()]
        diffs = [
            Difference(key=s.value.query, side="Query reaches before available event history",
                       detail=(f"query starts {s.value.query_start.isoformat()}, history "
                               f"available from {s.value.coverage_start.isoformat()} "
                               f"({s.evidence.evidence_id})"))
            for s in logs if not s.value.covers_query
        ]
        return IPECheckResult(
            check_id="IPE-AC02-06",
            population="CloudTrail event history",
            check_type=CheckType.COMPLETENESS,
            description=self.definition.ipe_checks[5].description,
            source_a="Query windows required by the test",
            source_b="CloudTrail event history available",
            count_a=len(logs),
            count_b=len(logs) - len(diffs),
            matched=len(logs) - len(diffs),
            differences=diffs,
            evidence_refs=[s.evidence.evidence_id for s in logs],
        )

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC02Populations, ctx: RunContext) -> list[Occurrence]:
        return [
            Occurrence(
                key=e.emp_id,
                label=f"{e.full_name} ({e.title})",
                fields={
                    "Termination date": e.termination_date,
                    "Department": e.department,
                    "IAM user(s)": ", ".join(pops.iam_users_of(e.emp_id)) or "none",
                    "GitHub login(s)": ", ".join(pops.github_logins_of(e.emp_id)) or "none",
                },
            )
            for e in pops.terminated
        ]

    def population_tables(self, pops: AC02Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for e in pops.terminated:
            assert e.termination_date
            users: list[str | None] = [*pops.iam_users_of(e.emp_id)] or [None]
            logins = pops.github_logins_of(e.emp_id)
            for u in users:
                state = iam_state(pops.cred_by_user.get(u)) if u else "No IAM account"
                ev = pops.removal_event(u) if u else None
                bd = (ctx.calendar.business_days_between(e.termination_date,
                                                         ev.event_time.date())
                      if ev else None)
                rows.append([
                    e.emp_id, e.full_name, e.department, e.termination_date, u or "-", state,
                    ev.event_time if ev else ("Not removed" if state == "Active" else "-"),
                    bd if bd is not None else "-",
                    "; ".join(pops.activity_after(u, e.termination_date)) if u else "-",
                    ", ".join(logins) or "-",
                    ", ".join("Yes" if g.lower() in pops.member_logins else "No"
                              for g in logins) or "-",
                ])
        terms = Table(
            title="Terminated employees in the audit period and mapped accounts",
            columns=["Emp ID", "Name", "Department", "Termination date", "IAM user",
                     "IAM status at extraction", "IAM removal (CloudTrail, UTC)",
                     "Business days", "Activity after termination", "GitHub login",
                     "GitHub member at extraction"],
            rows=rows,
            evidence_ids=[pops.roster.evidence.evidence_id, pops.idmap.evidence.evidence_id,
                          pops.creds.evidence.evidence_id, pops.iam_changes.evidence.evidence_id,
                          pops.members.evidence.evidence_id],
        )
        hc = Table(
            title="Payroll headcount roll-forward (independent completeness source)",
            columns=["Period start", "Period end", "Opening", "Hires", "Terminations",
                     "Closing"],
            rows=[[r.period_start, r.period_end, r.opening_headcount, r.hires, r.terminations,
                   r.closing_headcount] for r in pops.headcount.value],
            evidence_ids=[pops.headcount.evidence.evidence_id],
        )
        logs = [pops.iam_changes, *pops.activity.values()]
        ct = Table(
            title="CloudTrail queries",
            columns=["Evidence", "Query", "Window start (UTC)", "Window end (UTC)",
                     "History available from (UTC)", "Events returned"],
            rows=[[s.evidence.evidence_id, s.value.query, s.value.query_start,
                   s.value.query_end, s.value.coverage_start, len(s.value.events)]
                  for s in logs],
            evidence_ids=[s.evidence.evidence_id for s in logs],
        )
        return [terms, hc, ct]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC02Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        e = pops.employees[occurrence.key]
        assert e.termination_date
        out: list[AttributeResult] = []
        if "A" in attributes:
            out += self._test_removed(e, pops)
        if "B" in attributes:
            out += self._test_timely(e, pops, ctx)
        if "C" in attributes:
            out += self._test_activity(e, pops)
        return out

    def _no_accounts(self, attr: str, pops: AC02Populations, what: str) -> AttributeResult:
        return AttributeResult(
            attr, Result.NA,
            f"No {what} mapped to this employee per the identity correlation register "
            f"({pops.idmap.evidence.evidence_id}); register completeness validated by "
            "IPE-AC02-04/05.",
            evidence_refs=(pops.idmap.evidence.evidence_id,))

    def _test_removed(self, e: Employee, pops: AC02Populations) -> list[AttributeResult]:
        users, logins = pops.iam_users_of(e.emp_id), pops.github_logins_of(e.emp_id)
        if not users and not logins:
            return [self._no_accounts("A", pops, "IAM user or GitHub login")]
        as_of = pops.creds.value.generated_at.date().isoformat()
        out = []
        for u in users:
            c = pops.cred_by_user.get(u)
            refs = (pops.users.evidence.evidence_id, pops.creds.evidence.evidence_id)
            state = iam_state(c)
            if state == "Active":
                assert c
                out.append(AttributeResult(
                    "A", Result.EXCEPTION,
                    f"IAM user {u} still exists as at {as_of} with "
                    f"{active_credentials(c)}.", sub_item=f"IAM:{u}", evidence_refs=refs))
            else:
                detail = ("no longer exists in IAM" if state == "Deleted" else
                          "exists with no console password and no active access key")
                out.append(AttributeResult("A", Result.PASS, f"IAM user {u} {detail} as at "
                                           f"{as_of}.", sub_item=f"IAM:{u}", evidence_refs=refs))
        for g in logins:
            gh_refs = (pops.members.evidence.evidence_id,)
            if g.lower() in pops.member_logins:
                out.append(AttributeResult(
                    "A", Result.EXCEPTION,
                    f"GitHub login {g} is still a member of organization "
                    f"{pops.members.evidence.source_system.split()[-1]} at extraction, "
                    f"terminated {e.termination_date}.",
                    sub_item=f"GitHub:{g}", evidence_refs=gh_refs))
            else:
                out.append(AttributeResult("A", Result.PASS,
                                           f"GitHub login {g} is not an organization member.",
                                           sub_item=f"GitHub:{g}", evidence_refs=gh_refs))
        return out

    def _test_timely(self, e: Employee, pops: AC02Populations, ctx: RunContext
                     ) -> list[AttributeResult]:
        assert e.termination_date
        users = pops.iam_users_of(e.emp_id)
        if not users:
            return [self._no_accounts("B", pops, "IAM user")]
        sla = ctx.config.sla.termination_removal_business_days
        log = pops.iam_changes
        out = []
        for u in users:
            refs = (log.evidence.evidence_id, pops.creds.evidence.evidence_id)
            state = iam_state(pops.cred_by_user.get(u))
            if state == "Active":
                elapsed = ctx.calendar.business_days_between(e.termination_date,
                                                             ctx.started_at.date())
                out.append(AttributeResult(
                    "B", Result.EXCEPTION,
                    f"Access for {u} not removed: terminated {e.termination_date}, still active "
                    f"at extraction ({elapsed} business days; SLA {sla}).",
                    sub_item=f"IAM:{u}", evidence_refs=refs))
                continue
            ev = pops.removal_event(u)
            if ev is None:
                why = ("CloudTrail history does not reach the removal (see IPE-AC02-06)"
                       if not log.value.covers_query else
                       "no removal event for this user in CloudTrail")
                out.append(AttributeResult(
                    "B", Result.EXCEPTION, f"{u} is {state.lower()} but the removal date is "
                    f"not evidenced: {why}.", sub_item=f"IAM:{u}", evidence_refs=refs))
                continue
            bd = ctx.calendar.business_days_between(e.termination_date, ev.event_time.date())
            text = (f"Terminated {e.termination_date}; {ev.event_name} for {u} at "
                    f"{ev.event_time.strftime('%Y-%m-%d %H:%M')} UTC by {ev.actor} "
                    f"(event {ev.event_id[:8]}): {bd} business day(s), SLA {sla}.")
            if bd > sla:
                out.append(AttributeResult("B", Result.EXCEPTION,
                                           text + f" Exceeds SLA by {bd - sla}.",
                                           sub_item=f"IAM:{u}", evidence_refs=refs))
            else:
                out.append(AttributeResult("B", Result.PASS, text, sub_item=f"IAM:{u}",
                                           evidence_refs=refs))
        return out

    def _test_activity(self, e: Employee, pops: AC02Populations) -> list[AttributeResult]:
        assert e.termination_date
        users = pops.iam_users_of(e.emp_id)
        if not users:
            return [self._no_accounts("C", pops, "IAM user")]
        out = []
        for u in users:
            log = pops.activity.get(u)
            refs = tuple(x for x in (log.evidence.evidence_id if log else None,
                                     pops.creds.evidence.evidence_id) if x)
            found = pops.activity_after(u, e.termination_date)
            if found:
                out.append(AttributeResult(
                    "C", Result.EXCEPTION,
                    f"{u} was used after termination on {e.termination_date}: "
                    + "; ".join(found[:5]) + (f"; and {len(found) - 5} more" if len(found) > 5
                                              else "") + ".",
                    sub_item=f"IAM:{u}", evidence_refs=refs))
            else:
                n = len(log.value.events) if log else 0
                out.append(AttributeResult(
                    "C", Result.PASS,
                    f"No activity by {u} after {e.termination_date}: {n} CloudTrail event(s) "
                    "from the termination date, none on a later date; no later use in the "
                    "credential report.",
                    sub_item=f"IAM:{u}", evidence_refs=refs))
        return out
