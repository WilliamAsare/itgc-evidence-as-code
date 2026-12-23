"""AC-03 Privileged access."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from functools import cached_property
from typing import TYPE_CHECKING, Any

from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    AuthorizationSnapshot,
    CredentialReport,
    CredentialStatus,
    DirectoryRole,
    DirectoryUser,
    Employee,
    IdentityLink,
    OrgMember,
    PrivilegedGrant,
    RootUseRecord,
)
from itgc.controls._shared.iam import admin_sources
from itgc.controls._shared.ipe_common import (
    iam_users_vs_credential_report,
    principals_vs_authorization_details,
)
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.context import RunContext

ROOT_KEY = "AWS root"
MFA_KEYS = {"aws:multifactorauthpresent"}


def occ_key(system: str, ptype: str, name: str) -> str:
    return f"{system} {ptype}:{name}"


def _as_list(v: Any) -> list[Any]:
    return [] if v is None else v if isinstance(v, list) else [v]


def trust_requires_mfa(trust: dict[str, Any]) -> tuple[str, str]:
    """('required' | 'missing' | 'service-only', detail) for a role trust policy."""
    people_statements = []
    for st in _as_list(trust.get("Statement")):
        if st.get("Effect") != "Allow":
            continue
        principal = st.get("Principal", {})
        if isinstance(principal, dict) and set(principal) <= {"Service"}:
            continue
        people_statements.append(st)
    if not people_statements:
        return "service-only", "trust policy allows AWS services only"
    missing = []
    for st in people_statements:
        cond = st.get("Condition", {})
        keys = {k.lower(): v for op in ("Bool", "BoolIfExists")
                for k, v in (cond.get(op) or {}).items()}
        if not any(str(keys.get(k, "")).lower() == "true" for k in MFA_KEYS):
            missing.append(str(st.get("Principal")))
    if missing:
        return "missing", f"no aws:MultiFactorAuthPresent condition for {', '.join(missing)}"
    return "required", "trust policy requires aws:MultiFactorAuthPresent = true"


@dataclass(frozen=True)
class Privileged:
    key: str
    system: str
    ptype: str  # user, role, root, owner
    name: str
    basis: str


@dataclass
class AC03Populations:
    users: Sourced[list[DirectoryUser]]
    roles: Sourced[list[DirectoryRole]]
    authz: Sourced[AuthorizationSnapshot]
    creds: Sourced[CredentialReport]
    members: Sourced[list[OrgMember]]
    owners: Sourced[list[OrgMember]]
    no_2fa: Sourced[list[OrgMember]]
    root_activity: Sourced[AuditLog]
    register: Sourced[list[PrivilegedGrant]]
    root_log: Sourced[list[RootUseRecord]]
    roster: Sourced[list[Employee]]
    idmap: Sourced[list[IdentityLink]]
    period: AuditPeriod

    @cached_property
    def privileged(self) -> list[Privileged]:
        snap = self.authz.value
        out = []
        for u in sorted(self.users.value, key=lambda u: u.name):
            src = admin_sources(snap, "user", u.name)
            if src:
                out.append(Privileged(occ_key("AWS", "user", u.name), "AWS", "user", u.name,
                                      ", ".join(src)))
        for r in sorted(self.roles.value, key=lambda r: r.name):
            if r.service_linked:
                continue
            src = admin_sources(snap, "role", r.name)
            if src:
                out.append(Privileged(occ_key("AWS", "role", r.name), "AWS", "role", r.name,
                                      ", ".join(src)))
        out.append(Privileged(ROOT_KEY, "AWS", "root", "<root_account>",
                              "Account root user (unrestricted by IAM policy)"))
        for o in sorted(self.owners.value, key=lambda o: o.login.lower()):
            out.append(Privileged(occ_key("GitHub", "owner", o.login), "GitHub", "owner",
                                  o.login, "Organization owner"))
        return out

    @cached_property
    def by_key(self) -> dict[str, Privileged]:
        return {p.key: p for p in self.privileged}

    @cached_property
    def root(self) -> CredentialStatus | None:
        return next((r for r in self.creds.value.rows if r.is_root), None)

    def grant_for(self, p: Privileged) -> PrivilegedGrant | None:
        ptype = "owner" if p.system == "GitHub" else p.ptype
        for g in self.register.value:
            if (g.system == p.system and g.principal_type == ptype
                    and g.principal_name.lower() == p.name.lower()):
                return g
        return None

    def holder_email(self, p: Privileged) -> str | None:
        emps = {e.emp_id: e for e in self.roster.value}
        for ln in self.idmap.value:
            if ((p.system == "AWS" and ln.iam_user == p.name)
                    or (p.system == "GitHub" and (ln.github_login or "").lower()
                        == p.name.lower())) and ln.emp_id in emps:
                return emps[ln.emp_id].email.lower()
        return None

    def root_days(self) -> dict[date, list[AuditEvent]]:
        days: dict[date, list[AuditEvent]] = defaultdict(list)
        for e in self.root_activity.value.events:
            if self.period.contains(e.event_time.date()):
                days[e.event_time.date()].append(e)
        return dict(sorted(days.items()))


@register_control
class AC03PrivilegedAccess(Control[AC03Populations]):
    requires = ("identity", "audit_log", "code_host", "hr", "identity_map",
                "privileged_register", "root_usage_log")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC03Populations:
        assert (sources.identity and sources.audit_log and sources.code_host and sources.hr
                and sources.identity_map and sources.privileged_register
                and sources.root_usage_log)
        period = ctx.config.period
        idp, gh = sources.identity, sources.code_host
        return AC03Populations(
            users=idp.users(),
            roles=idp.roles(),
            authz=idp.authorization_details(),
            creds=idp.credential_report(),
            members=gh.org_members(),
            owners=gh.org_owners(),
            no_2fa=gh.members_without_2fa(),
            root_activity=sources.audit_log.activity_by(
                "root", datetime.combine(period.start, time.min, tzinfo=UTC), ctx.as_of),
            register=sources.privileged_register.grants(),
            root_log=sources.root_usage_log.uses(),
            roster=sources.hr.roster(),
            idmap=sources.identity_map.links(),
            period=period,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC03Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        return [
            iam_users_vs_credential_report("IPE-AC03-01", d.ipe_checks[0].description,
                                           pops.users, pops.creds),
            principals_vs_authorization_details("IPE-AC03-02", d.ipe_checks[1].description,
                                                pops.users, pops.roles, pops.authz),
            self._ipe_snapshot_integrity(pops),
            self._ipe_github_subsets(pops),
            self._ipe_root_coverage(pops),
        ]

    def _ipe_snapshot_integrity(self, pops: AC03Populations) -> IPECheckResult:
        snap = pops.authz.value
        diffs: list[Difference] = []
        refs: list[tuple[str, str]] = []
        for ent in [*snap.users.values(), *snap.roles.values(), *snap.groups.values()]:
            for arn in ent.managed_policy_arns:
                refs.append((ent.name, arn))
                meta = snap.managed_policies.get(arn)
                if meta is None or not meta.get("document"):
                    diffs.append(Difference(key=f"{ent.name} -> {arn}",
                                            side="Attached policy has no document",
                                            detail="Privilege analysis incomplete"))
            for g in ent.groups:
                if g not in snap.groups:
                    diffs.append(Difference(key=f"{ent.name} -> group {g}",
                                            side="Group membership without group detail",
                                            detail="Group policies not analysed"))
        roots = [r for r in pops.creds.value.rows if r.is_root]
        if len(roots) != 1:
            diffs.append(Difference(key="<root_account>", side="Credential report root rows",
                                    detail=f"{len(roots)} root row(s); expected 1"))
        return IPECheckResult(
            check_id="IPE-AC03-03",
            population="Entitlement snapshot",
            check_type=CheckType.INTEGRITY,
            description=self.definition.ipe_checks[2].description,
            source_a=f"Policy attachments ({pops.authz.evidence.evidence_id})",
            source_b=f"Policy documents and groups ({pops.authz.evidence.evidence_id}); "
                     f"credential report ({pops.creds.evidence.evidence_id})",
            count_a=len(refs),
            count_b=len(refs) - sum(1 for d in diffs if d.side.startswith("Attached")),
            matched=len(refs) - sum(1 for d in diffs if d.side.startswith("Attached")),
            differences=diffs,
            evidence_refs=[pops.authz.evidence.evidence_id, pops.creds.evidence.evidence_id],
        )

    def _ipe_github_subsets(self, pops: AC03Populations) -> IPECheckResult:
        members = [m.login.lower() for m in pops.members.value]
        owners = [o.login.lower() for o in pops.owners.value]
        # An owner without 2FA is on both lists; count them once. A login repeated within
        # one list is still reported as a duplicate.
        subset = owners + [m.login.lower() for m in pops.no_2fa.value
                           if m.login.lower() not in set(owners)]
        r = reconcile_keys(
            check_id="IPE-AC03-04",
            population="GitHub owners and 2FA status",
            description=self.definition.ipe_checks[3].description,
            source_a=(f"Owners ({pops.owners.evidence.evidence_id}) and members without 2FA "
                      f"({pops.no_2fa.evidence.evidence_id})"),
            keys_a=subset,
            source_b=f"Organization members ({pops.members.evidence.evidence_id})",
            keys_b=members,
            only_in_a_label="Not in the member list",
            only_in_b_label="Member (not owner / 2FA enabled)",
            explain=lambda _k, side: ("Expected: ordinary member."
                                      if side.startswith("Member") else ""),
            evidence_refs=[pops.owners.evidence.evidence_id, pops.no_2fa.evidence.evidence_id,
                           pops.members.evidence.evidence_id],
        )
        # Only "not in the member list" matters; members that are not owners are expected
        # and listing them would bury the result, so drop them from the detail.
        r.differences = [x for x in r.differences if not x.side.startswith("Member")]
        return r

    def _ipe_root_coverage(self, pops: AC03Populations) -> IPECheckResult:
        log = pops.root_activity
        diffs = [] if log.value.covers_query else [Difference(
            key=log.value.query, side="Query reaches before available event history",
            detail=(f"audit period starts {log.value.query_start.isoformat()}, history from "
                    f"{log.value.coverage_start.isoformat()}"))]
        return IPECheckResult(
            check_id="IPE-AC03-05",
            population="CloudTrail root activity",
            check_type=CheckType.COMPLETENESS,
            description=self.definition.ipe_checks[4].description,
            source_a=f"Audit period {pops.period.start} to {pops.period.end}",
            source_b=f"CloudTrail history available ({log.evidence.evidence_id})",
            count_a=1, count_b=0 if diffs else 1, matched=0 if diffs else 1,
            differences=diffs, evidence_refs=[log.evidence.evidence_id],
        )

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC03Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=p.key, label=f"{p.system} {p.ptype} {p.name}",
                           fields={"System": p.system, "Type": p.ptype, "Basis": p.basis})
                for p in pops.privileged]

    def population_tables(self, pops: AC03Populations, ctx: RunContext) -> list[Table]:
        creds = pops.creds.value.users()
        roles = {r.name: r for r in pops.roles.value}
        no2fa = {m.login.lower() for m in pops.no_2fa.value}
        rows = []
        for p in pops.privileged:
            g = pops.grant_for(p)
            if p.ptype == "user":
                c = creds.get(p.name)
                mfa = ("Yes" if c.mfa_active else "No") if c else "?"
                extra = (f"console {'yes' if c.password_enabled else 'no'}, keys "
                         f"{int(c.access_key_1_active) + int(c.access_key_2_active)}"
                         if c else "")
            elif p.ptype == "role":
                status, _ = trust_requires_mfa(roles[p.name].trust_policy)
                mfa, extra = {"required": "Required in trust policy",
                              "missing": "Not required",
                              "service-only": "n/a (service)"}[status], ""
            elif p.ptype == "root":
                r = pops.root
                mfa = ("Yes" if r and r.mfa_active else "No")
                extra = (f"keys {int(r.access_key_1_active) + int(r.access_key_2_active)}, "
                         f"last sign-in {r.password_last_used:%Y-%m-%d}"
                         if r and r.password_last_used else "")
            else:
                mfa = "No (2FA disabled)" if p.name.lower() in no2fa else "Yes"
                extra = ""
            rows.append([p.system, p.ptype, p.name, p.basis, mfa, extra,
                         "Yes" if g else ("n/a" if p.ptype == "root" else "NO"),
                         g.justification if g else "", g.approved_by_email if g else "",
                         g.approved_on if g else None])
        priv = Table(
            title="Privileged principals (derived from system data)",
            columns=["System", "Type", "Name", "Basis for privilege", "MFA", "Credentials",
                     "On register", "Justification", "Approved by", "Approved on"],
            rows=rows,
            evidence_ids=[pops.users.evidence.evidence_id, pops.roles.evidence.evidence_id,
                          pops.authz.evidence.evidence_id, pops.creds.evidence.evidence_id,
                          pops.owners.evidence.evidence_id, pops.register.evidence.evidence_id],
            note=("Admin-equivalent: unconditional Allow on Resource * of Action *, iam:* or "
                  "NotAction, attached directly, through a group, or inline."),
        )
        matched = {id(pops.grant_for(p)) for p in pops.privileged}
        stale = Table(
            title="Register entries not matching a current privileged principal",
            columns=["System", "Type", "Principal", "Justification", "Approved by"],
            rows=[[g.system, g.principal_type, g.principal_name, g.justification,
                   g.approved_by_email] for g in pops.register.value
                  if id(g) not in matched and g.system in ("AWS", "GitHub")],
            evidence_ids=[pops.register.evidence.evidence_id],
            note="Informational: stale entries indicate the register is not maintained.",
        )
        logged = {u.use_date: u for u in pops.root_log.value}
        root_rows = []
        for day, evs in pops.root_days().items():
            u = logged.get(day)
            root_rows.append([day, len(evs), ", ".join(sorted({e.event_name for e in evs})),
                              u.ticket if u else "NOT LOGGED", u.approved_by_email if u else ""])
        root = Table(
            title="Root activity days in the audit period (CloudTrail) vs root usage log",
            columns=["Date (UTC)", "Events", "Actions", "Ticket", "Approved by"],
            rows=root_rows,
            evidence_ids=[pops.root_activity.evidence.evidence_id,
                          pops.root_log.evidence.evidence_id],
        )
        return [priv, stale, root]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC03Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        p = pops.by_key[occurrence.key]
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._test_justification(p, pops))
        if "B" in attributes:
            out.append(self._test_mfa(p, pops))
        if "C" in attributes:
            out.extend(self._test_root_use(p, pops))
        if "D" in attributes:
            out.append(self._test_root_keys(p, pops))
        return out

    def _test_justification(self, p: Privileged, pops: AC03Populations) -> AttributeResult:
        ref = (pops.register.evidence.evidence_id,)
        if p.ptype == "root":
            return AttributeResult("A", Result.NA, "Root is inherent to the account; its use "
                                   "is governed by attributes C and D.", evidence_refs=ref)
        g = pops.grant_for(p)
        if g is None:
            return AttributeResult("A", Result.EXCEPTION,
                                   f"{p.name} holds privileged access ({p.basis}) but is not on "
                                   "the privileged access register: no justification or "
                                   "approval on file.", evidence_refs=ref)
        issues = []
        if not g.justification.strip():
            issues.append("no justification")
        if not g.approved_by_email or not g.approved_on:
            issues.append("approval not evidenced")
        holder = pops.holder_email(p)
        if holder and g.approved_by_email and g.approved_by_email.lower() == holder:
            issues.append("approved by the holder of the access")
        text = (f"Register: '{g.justification}', approved by {g.approved_by_email} on "
                f"{g.approved_on}.")
        if issues:
            return AttributeResult("A", Result.EXCEPTION, text + " Exception: "
                                   + "; ".join(issues) + ".", evidence_refs=ref)
        return AttributeResult("A", Result.PASS, text, evidence_refs=ref)

    def _test_mfa(self, p: Privileged, pops: AC03Populations) -> AttributeResult:
        if p.ptype in ("user", "root"):
            c = pops.root if p.ptype == "root" else pops.creds.value.users().get(p.name)
            ref = (pops.creds.evidence.evidence_id,)
            if c is None:
                return AttributeResult("B", Result.EXCEPTION, f"{p.name} not found in the "
                                       "credential report; MFA cannot be confirmed.",
                                       evidence_refs=ref)
            if c.mfa_active:
                return AttributeResult("B", Result.PASS, f"Credential report: mfa_active true "
                                       f"for {p.name}.", evidence_refs=ref)
            return AttributeResult("B", Result.EXCEPTION, f"Credential report: mfa_active false "
                                   f"for {p.name}, which holds {p.basis}.", evidence_refs=ref)
        if p.ptype == "role":
            role = next(r for r in pops.roles.value if r.name == p.name)
            status, detail = trust_requires_mfa(role.trust_policy)
            ref = (pops.roles.evidence.evidence_id,)
            result = {"required": Result.PASS, "missing": Result.EXCEPTION,
                      "service-only": Result.NA}[status]
            return AttributeResult("B", result, f"Role {p.name}: {detail}.", evidence_refs=ref)
        ref = (pops.no_2fa.evidence.evidence_id,)
        if p.name.lower() in {m.login.lower() for m in pops.no_2fa.value}:
            return AttributeResult("B", Result.EXCEPTION, f"GitHub owner {p.name} does not have "
                                   "two-factor authentication enabled.", evidence_refs=ref)
        return AttributeResult("B", Result.PASS, f"GitHub owner {p.name} is not on the "
                               "2FA-disabled member list.", evidence_refs=ref)

    def _test_root_use(self, p: Privileged, pops: AC03Populations) -> list[AttributeResult]:
        if p.ptype != "root":
            return [AttributeResult("C", Result.NA, "Applies to the root user only.")]
        refs = (pops.root_activity.evidence.evidence_id, pops.root_log.evidence.evidence_id)
        logged = {u.use_date: u for u in pops.root_log.value}
        days = pops.root_days()
        out = []
        for day, evs in days.items():
            # Count and conclusion first (the run summary shows only the start of this
            # text); the full timeline follows for the workpaper.
            used = f"Root used on {day}: {len(evs)} event(s)"
            timeline = " Events (UTC): " + ", ".join(
                f"{e.event_time:%H:%M} {e.event_name}" for e in evs) + "."
            u = logged.get(day)
            if u is None:
                out.append(AttributeResult("C", Result.EXCEPTION,
                                           f"{used}, with no entry in the root usage log: use "
                                           "not approved or documented." + timeline,
                                           sub_item=day.isoformat(), evidence_refs=refs))
            elif not u.ticket or not u.approved_by_email:
                out.append(AttributeResult("C", Result.EXCEPTION,
                                           f"{used}; the log entry lacks a ticket or approver."
                                           + timeline,
                                           sub_item=day.isoformat(), evidence_refs=refs))
            else:
                out.append(AttributeResult("C", Result.PASS,
                                           f"{used}; logged as '{u.activity}', ticket "
                                           f"{u.ticket}, approved by {u.approved_by_email} on "
                                           f"{u.approved_on}." + timeline,
                                           sub_item=day.isoformat(), evidence_refs=refs))
        r = pops.root
        last = r.password_last_used if r else None
        if last and pops.period.contains(last.date()) and last.date() not in days:
            out.append(AttributeResult(
                "C", Result.EXCEPTION,
                f"Credential report shows root sign-in {last:%Y-%m-%d %H:%M} UTC with no "
                "CloudTrail root activity that day: CloudTrail evidence is incomplete.",
                sub_item=last.date().isoformat(),
                evidence_refs=(pops.creds.evidence.evidence_id, *refs)))
        if not out:
            out.append(AttributeResult("C", Result.PASS, "No root activity recorded in "
                                       "CloudTrail during the audit period.",
                                       evidence_refs=refs))
        return out

    def _test_root_keys(self, p: Privileged, pops: AC03Populations) -> AttributeResult:
        if p.ptype != "root":
            return AttributeResult("D", Result.NA, "Applies to the root user only.")
        ref = (pops.creds.evidence.evidence_id,)
        r = pops.root
        if r is None:
            return AttributeResult("D", Result.EXCEPTION, "No root row in the credential "
                                   "report.", evidence_refs=ref)
        if r.access_key_1_active or r.access_key_2_active:
            return AttributeResult("D", Result.EXCEPTION, "Root has an active access key per "
                                   "the credential report.", evidence_refs=ref)
        return AttributeResult("D", Result.PASS, "Credential report: root access_key_1_active "
                               "and access_key_2_active are false.", evidence_refs=ref)
