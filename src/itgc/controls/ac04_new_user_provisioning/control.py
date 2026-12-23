"""AC-04 New user provisioning."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    AccessRequest,
    AuditEvent,
    AuditLog,
    DirectoryUser,
    Employee,
    IdentityLink,
    OrgMember,
)
from itgc.controls._shared.ipe_common import ticket_export_integrity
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
GH_USER = "GitHub::User"
NOT_APPROVED = {"Rejected", "Cancelled"}


def _fmt(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _grant_token(e: AuditEvent) -> str | None:
    if e.event_name == "AddUserToGroup":
        groups = e.iam_names("AWS::IAM::Group")
        return f"group:{groups[0]}" if groups else None
    if e.event_name == "AttachUserPolicy":
        arns = e.targets("AWS::IAM::Policy")
        return f"policy:{arns[0].rsplit('/', 1)[-1]}" if arns else None
    if e.event_name == "PutUserPolicy":
        return "inline:(inline policy)"
    return None


@dataclass(frozen=True)
class NewAccount:
    key: str
    system: str  # AWS, GitHub
    name: str
    created_at: datetime
    created_by: str
    source: str  # where creation is evidenced
    deleted_at: datetime | None
    in_directory: bool  # still present in ListUsers / member list


@dataclass
class AC04Populations:
    users: Sourced[list[DirectoryUser]]
    iam_changes: Sourced[AuditLog]
    members: Sourced[list[OrgMember]]
    owners: Sourced[list[OrgMember]]
    gh_audit: Sourced[AuditLog]
    requests: Sourced[list[AccessRequest]]
    roster: Sourced[list[Employee]]
    idmap: Sourced[list[IdentityLink]]
    period: AuditPeriod
    authorized_approvers: list[str]
    grant_window: timedelta

    def iam_events(self, name: str) -> list[AuditEvent]:
        return [e for e in self.iam_changes.value.events if name in e.iam_names(IAM_USER)]

    @cached_property
    def created_in_period_listusers(self) -> dict[str, DirectoryUser]:
        return {u.name: u for u in self.users.value if self.period.contains(u.created.date())}

    @cached_property
    def create_events(self) -> dict[str, AuditEvent]:
        out: dict[str, AuditEvent] = {}
        for e in self.iam_changes.value.events:
            if e.event_name == "CreateUser" and self.period.contains(e.event_time.date()):
                for n in e.iam_names(IAM_USER):
                    out.setdefault(n, e)
        return out

    def deleted_at(self, name: str) -> datetime | None:
        return next((e.event_time for e in self.iam_events(name)
                     if e.event_name == "DeleteUser"), None)

    @cached_property
    def gh_adds(self) -> dict[str, AuditEvent]:
        out: dict[str, AuditEvent] = {}
        for e in self.gh_audit.value.events:
            if e.event_name == "org.add_member" and self.period.contains(e.event_time.date()):
                for n in e.targets(GH_USER):
                    out[n.lower()] = e
        return out

    def gh_removed_after(self, login: str, after: datetime) -> datetime | None:
        return next((e.event_time for e in self.gh_audit.value.events
                     if e.event_name == "org.remove_member" and e.event_time >= after
                     and login.lower() in {t.lower() for t in e.targets(GH_USER)}), None)

    @cached_property
    def accounts(self) -> list[NewAccount]:
        out = []
        listed = {u.name for u in self.users.value}
        for name in sorted(set(self.created_in_period_listusers) | set(self.create_events)):
            ev = self.create_events.get(name)
            u = self.created_in_period_listusers.get(name)
            created = ev.event_time if ev else u.created if u else None
            assert created is not None
            out.append(NewAccount(
                key=f"AWS user:{name}", system="AWS", name=name, created_at=created,
                created_by=ev.actor if ev else "(no CreateUser event)",
                source="CloudTrail CreateUser" if ev else "ListUsers CreateDate",
                deleted_at=self.deleted_at(name), in_directory=name in listed))
        members = {m.login.lower() for m in self.members.value}
        for login, ev in sorted(self.gh_adds.items()):
            shown = next((t for t in ev.targets(GH_USER) if t.lower() == login), login)
            out.append(NewAccount(
                key=f"GitHub member:{shown}", system="GitHub", name=shown,
                created_at=ev.event_time, created_by=ev.actor, source="Audit log org.add_member",
                deleted_at=self.gh_removed_after(login, ev.event_time),
                in_directory=login in members))
        return out

    @cached_property
    def by_key(self) -> dict[str, NewAccount]:
        return {a.key: a for a in self.accounts}

    def request_for(self, a: NewAccount) -> tuple[AccessRequest | None, list[AccessRequest]]:
        """(usable request, all matching requests) for the account."""
        matches = [r for r in self.requests.value
                   if r.system == a.system and r.account_name.lower() == a.name.lower()]
        usable = [r for r in matches if r.status not in NOT_APPROVED]
        usable.sort(key=lambda r: r.requested_at)
        return (usable[0] if usable else None), matches

    def granted(self, a: NewAccount) -> list[str]:
        if a.system == "GitHub":
            owners = {o.login.lower() for o in self.owners.value}
            return ["role:owner" if a.name.lower() in owners else "role:member"]
        end = a.created_at + self.grant_window
        tokens = [_grant_token(e) for e in self.iam_events(a.name)
                  if a.created_at <= e.event_time <= end]
        return sorted({t for t in tokens if t})

    def employee_by_email(self, email: str) -> Employee | None:
        return next((e for e in self.roster.value if e.email.lower() == email.lower()), None)

    def manager_email(self, email: str) -> str | None:
        emp = self.employee_by_email(email)
        if emp is None or not emp.manager_emp_id:
            return None
        mgr = next((e for e in self.roster.value if e.emp_id == emp.manager_emp_id), None)
        return mgr.email.lower() if mgr else None


@register_control
class AC04NewUserProvisioning(Control[AC04Populations]):
    requires = ("identity", "audit_log", "code_host", "access_requests", "hr", "identity_map")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC04Populations:
        assert (sources.identity and sources.audit_log and sources.code_host
                and sources.access_requests and sources.hr and sources.identity_map)
        cfg = ctx.config
        start = datetime.combine(cfg.period.start, time.min, tzinfo=UTC)
        end = ctx.as_of  # same window as AC-02, so the evidence is shared
        return AC04Populations(
            users=sources.identity.users(),
            iam_changes=sources.audit_log.identity_changes(start, end),
            members=sources.code_host.org_members(),
            owners=sources.code_host.org_owners(),
            gh_audit=sources.code_host.org_audit_log(
                start, datetime.combine(cfg.period.end, time.max, tzinfo=UTC)),
            requests=sources.access_requests.requests(),
            roster=sources.hr.roster(),
            idmap=sources.identity_map.links(),
            period=cfg.period,
            authorized_approvers=[a.lower() for a in cfg.provisioning.authorized_approvers],
            grant_window=timedelta(days=cfg.provisioning.grant_window_days),
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC04Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        return [
            self._ipe_creates(pops),
            self._coverage("IPE-AC04-02", "CloudTrail IAM events", d.ipe_checks[1].description,
                           pops.iam_changes, pops),
            self._coverage("IPE-AC04-03", "GitHub organization audit log",
                           d.ipe_checks[2].description, pops.gh_audit, pops),
            self._ipe_github_members(pops),
            ticket_export_integrity(
                "IPE-AC04-05", "Access request export", d.ipe_checks[4].description,
                pops.requests, lambda r: r.request_id, lambda r: r.approved_by_email,
                lambda r: r.approved_at, pops.period.start, pops.period.end),
        ]

    def _ipe_creates(self, pops: AC04Populations) -> IPECheckResult:
        def explain(name: str, side: str) -> str:
            if side.startswith("CreateUser"):
                gone = pops.deleted_at(name)
                return (f"Deleted {_fmt(gone)} (DeleteUser); added to the population from "
                        "CloudTrail." if gone else "")
            return ""

        u_ev, c_ev = pops.users.evidence.evidence_id, pops.iam_changes.evidence.evidence_id
        return reconcile_keys(
            check_id="IPE-AC04-01",
            population="IAM users created in the period",
            description=self.definition.ipe_checks[0].description,
            source_a=f"ListUsers, CreateDate in the period ({u_ev})",
            keys_a=list(pops.created_in_period_listusers),
            source_b=f"CloudTrail CreateUser events in the period ({c_ev})",
            keys_b=list(pops.create_events),
            only_in_a_label="Created per ListUsers, no CreateUser event",
            only_in_b_label="CreateUser event, not in ListUsers",
            explain=explain,
            evidence_refs=[u_ev, c_ev],
        )

    def _coverage(self, check_id: str, population: str, description: str,
                  log: Sourced[AuditLog], pops: AC04Populations) -> IPECheckResult:
        diffs = [] if log.value.covers_query else [Difference(
            key=log.value.query, side="Query reaches before available event history",
            detail=(f"audit period starts {pops.period.start}, history available from "
                    f"{log.value.coverage_start:%Y-%m-%d}"))]
        return IPECheckResult(
            check_id=check_id, population=population, check_type=CheckType.COMPLETENESS,
            description=description,
            source_a=f"Audit period {pops.period.start} to {pops.period.end}",
            source_b=f"Event history available ({log.evidence.evidence_id})",
            count_a=1, count_b=0 if diffs else 1, matched=0 if diffs else 1,
            differences=diffs, evidence_refs=[log.evidence.evidence_id])

    def _ipe_github_members(self, pops: AC04Populations) -> IPECheckResult:
        still = [login for login, ev in pops.gh_adds.items()
                 if not pops.gh_removed_after(login, ev.event_time)]
        r = reconcile_keys(
            check_id="IPE-AC04-04",
            population="GitHub members added in the period",
            description=self.definition.ipe_checks[3].description,
            source_a=(f"Added in the period and not removed, per audit log "
                      f"({pops.gh_audit.evidence.evidence_id})"),
            keys_a=still,
            source_b=f"Current organization members ({pops.members.evidence.evidence_id})",
            keys_b=[m.login.lower() for m in pops.members.value],
            only_in_a_label="Added, not removed, not a current member",
            only_in_b_label="Member before the period",
            evidence_refs=[pops.gh_audit.evidence.evidence_id, pops.members.evidence.evidence_id],
        )
        # Members who joined before the period are expected; only additions matter.
        r.differences = [x for x in r.differences if not x.side.startswith("Member before")]
        r.count_b = r.matched + len(r.differences)
        return r

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC04Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=a.key, label=f"{a.system} {a.name}", fields={
            "System": a.system, "Account": a.name, "Created (UTC)": a.created_at,
            "Created by": a.created_by})
            for a in pops.accounts]

    def population_tables(self, pops: AC04Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for a in pops.accounts:
            req, _ = pops.request_for(a)
            rows.append([a.system, a.name, a.created_at, a.created_by, a.source,
                         a.deleted_at, ", ".join(pops.granted(a)) or "(none recorded)",
                         req.request_id if req else "(none)",
                         "; ".join(req.access_requested) if req else "",
                         req.approved_by_email if req else "",
                         req.approved_at if req else None])
        accounts = Table(
            title="Accounts created in the audit period",
            columns=["System", "Account", "Created (UTC)", "Created by", "Creation evidenced by",
                     "Removed (UTC)", "Access granted at provisioning", "Request",
                     "Access requested", "Approved by", "Approved at (UTC)"],
            rows=rows,
            evidence_ids=[pops.users.evidence.evidence_id, pops.iam_changes.evidence.evidence_id,
                          pops.gh_audit.evidence.evidence_id, pops.owners.evidence.evidence_id,
                          pops.requests.evidence.evidence_id],
            note=(f"Access granted: groups and managed policies granted in CloudTrail within "
                  f"{pops.grant_window.days} days of creation; GitHub organization role."))
        used = {id(pops.request_for(a)[0]) for a in pops.accounts}
        other = Table(
            title="Access requests not matched to an account created in the period",
            columns=["Request", "System", "Account", "Access requested", "Status",
                     "Approved at (UTC)"],
            rows=[[r.request_id, r.system, r.account_name, "; ".join(r.access_requested),
                   r.status, r.approved_at] for r in pops.requests.value if id(r) not in used],
            evidence_ids=[pops.requests.evidence.evidence_id],
            note="Informational: rejected requests and accounts created outside the period.")
        return [accounts, other]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC04Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        a = pops.by_key[occurrence.key]
        req, matches = pops.request_for(a)
        refs = (pops.requests.evidence.evidence_id,)
        out: list[AttributeResult] = []
        approved = req is not None and bool(req.approved_by_email and req.approved_at)
        if "A" in attributes:
            if req is None:
                why = (f"only rejected/cancelled request(s): "
                       f"{', '.join(r.request_id for r in matches)}" if matches
                       else "no request in the access request export")
                out.append(AttributeResult("A", Result.EXCEPTION,
                                           f"{a.system} account {a.name} created "
                                           f"{_fmt(a.created_at)} by {a.created_by}: {why}.",
                                           evidence_refs=refs))
            elif not approved:
                out.append(AttributeResult("A", Result.EXCEPTION,
                                           f"Request {req.request_id} has no recorded approval.",
                                           evidence_refs=refs))
            else:
                out.append(AttributeResult("A", Result.PASS,
                                           f"Request {req.request_id} ({req.status}) for "
                                           f"'{'; '.join(req.access_requested)}'.",
                                           evidence_refs=refs))
        if "B" in attributes:
            out.append(self._test_timing(a, req if approved else None, pops))
        if "C" in attributes:
            out.append(self._test_approver(a, req if approved else None, pops))
        if "D" in attributes:
            out.append(self._test_access(a, req if approved else None, pops))
        return out

    def _created_ref(self, a: NewAccount, pops: AC04Populations) -> str:
        return (pops.iam_changes if a.system == "AWS" else pops.gh_audit).evidence.evidence_id

    def _test_timing(self, a: NewAccount, req: AccessRequest | None,
                     pops: AC04Populations) -> AttributeResult:
        refs = (pops.requests.evidence.evidence_id, self._created_ref(a, pops))
        if req is None or req.approved_at is None:
            return AttributeResult("B", Result.EXCEPTION,
                                   f"No approval evidenced before the account was created "
                                   f"({_fmt(a.created_at)}).", evidence_refs=refs)
        text = (f"Approved {_fmt(req.approved_at)}; account created {_fmt(a.created_at)} "
                f"({a.source}).")
        if req.approved_at >= a.created_at:
            return AttributeResult("B", Result.EXCEPTION,
                                   text + " Exception: approved after the account was created.",
                                   evidence_refs=refs)
        return AttributeResult("B", Result.PASS, text, evidence_refs=refs)

    def _test_approver(self, a: NewAccount, req: AccessRequest | None,
                       pops: AC04Populations) -> AttributeResult:
        refs = (pops.requests.evidence.evidence_id, pops.roster.evidence.evidence_id)
        if req is None or not req.approved_by_email:
            return AttributeResult("C", Result.NA, "No approved request; see attributes A "
                                   "and B.", evidence_refs=refs)
        approver = req.approved_by_email.lower()
        owner = approver in pops.authorized_approvers
        if approver == req.requested_for_email.lower():
            return AttributeResult("C", Result.EXCEPTION,
                                   f"Request {req.request_id} was approved by the person it "
                                   f"was for ({approver}).", evidence_refs=refs)
        if req.account_type != "human":
            if owner:
                return AttributeResult("C", Result.PASS,
                                       f"{req.account_type.title()} account approved by "
                                       f"{approver}, a configured system owner.",
                                       evidence_refs=refs)
            return AttributeResult("C", Result.EXCEPTION,
                                   f"{req.account_type.title()} account approved by {approver}, "
                                   "who is not a configured system owner.", evidence_refs=refs)
        manager = pops.manager_email(req.requested_for_email)
        if approver == manager:
            return AttributeResult("C", Result.PASS,
                                   f"Approved by {approver}, the requester's line manager per "
                                   "the HR roster.", evidence_refs=refs)
        if owner:
            return AttributeResult("C", Result.PASS,
                                   f"Approved by {approver}, a configured system owner.",
                                   evidence_refs=refs)
        return AttributeResult("C", Result.EXCEPTION,
                               f"Approved by {approver}, who is neither the requester's line "
                               f"manager ({manager or 'not found in HR roster'}) nor a "
                               "configured system owner.", evidence_refs=refs)

    def _test_access(self, a: NewAccount, req: AccessRequest | None,
                     pops: AC04Populations) -> AttributeResult:
        granted = pops.granted(a)
        src = (pops.iam_changes if a.system == "AWS" else pops.owners).evidence.evidence_id
        refs = (pops.requests.evidence.evidence_id, src)
        if req is None:
            return AttributeResult("D", Result.NA,
                                   f"No approved request to compare to; granted: "
                                   f"{', '.join(granted) or 'none recorded'}.",
                                   evidence_refs=refs)
        approved = {x.lower() for x in req.access_requested}
        extra = [g for g in granted if g.lower() not in approved]
        text = (f"Granted {', '.join(granted) or '(none recorded)'}; approved "
                f"{'; '.join(req.access_requested)}.")
        if extra:
            later = ""
            if a.system == "AWS":
                removed = [e for e in pops.iam_events(a.name)
                           if e.event_name == "RemoveUserFromGroup"
                           and any(f"group:{g}" in extra for g in e.iam_names("AWS::IAM::Group"))]
                if removed:
                    later = (f" ({', '.join(e.iam_names('AWS::IAM::Group')[0] for e in removed)} "
                             f"later removed {_fmt(removed[0].event_time)}.)")
            return AttributeResult("D", Result.EXCEPTION,
                                   text + f" Exception: {', '.join(extra)} granted without "
                                   "approval." + later, evidence_refs=refs)
        return AttributeResult("D", Result.PASS, text, evidence_refs=refs)
