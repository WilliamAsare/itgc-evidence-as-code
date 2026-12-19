"""AC-05 Service and generic accounts."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    AccessKey,
    AuthorizationSnapshot,
    CredentialReport,
    CredentialStatus,
    DirectoryRole,
    DirectoryUser,
    Employee,
    IdentityLink,
)
from itgc.controls._shared.ipe_common import (
    SERVICE_PATH,
    iam_users_vs_credential_report,
    principals_vs_authorization_details,
)
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import compare_fields
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import CredentialPolicy
    from itgc.engine.context import RunContext

SERVICE = "Service"
GENERIC = "Generic or shared"
PROGRAMMATIC = "Programmatic (employee-linked)"


@dataclass(frozen=True)
class KeySlot:
    slot: int
    rotated: datetime | None
    last_used: datetime | None


def active_keys(c: CredentialStatus) -> list[KeySlot]:
    out = []
    if c.access_key_1_active:
        out.append(KeySlot(1, c.access_key_1_last_rotated, c.access_key_1_last_used))
    if c.access_key_2_active:
        out.append(KeySlot(2, c.access_key_2_last_rotated, c.access_key_2_last_used))
    return out


@dataclass(frozen=True)
class NonHuman:
    key: str
    name: str
    category: str
    linked_emp_id: str | None


@dataclass
class AC05Populations:
    users: Sourced[list[DirectoryUser]]
    roles: Sourced[list[DirectoryRole]]
    authz: Sourced[AuthorizationSnapshot]
    creds: Sourced[CredentialReport]
    keys: Sourced[dict[str, list[AccessKey]]]
    roster: Sourced[list[Employee]]
    idmap: Sourced[list[IdentityLink]]
    policy: CredentialPolicy

    @property
    def as_of(self) -> datetime:
        return self.creds.value.generated_at

    def emp(self, emp_id: str | None) -> Employee | None:
        return next((e for e in self.roster.value if e.emp_id == emp_id), None)

    def emp_by_email(self, email: str) -> Employee | None:
        return next((e for e in self.roster.value if e.email.lower() == email.lower()), None)

    def owner_tag(self, name: str) -> str | None:
        ent = self.authz.value.users.get(name)
        return ent.tags.get(self.policy.owner_tag) if ent else None

    @cached_property
    def accounts(self) -> list[NonHuman]:
        return classify(self.users.value, self.creds.value, self.idmap.value, self.roster.value)

    @cached_property
    def by_key(self) -> dict[str, NonHuman]:
        return {a.key: a for a in self.accounts}


def classify(users: list[DirectoryUser], creds: CredentialReport, idmap: list[IdentityLink],
             roster: list[Employee]) -> list[NonHuman]:
    emps = {e.emp_id for e in roster}
    linked = {ln.iam_user: ln.emp_id for ln in idmap if ln.iam_user and ln.emp_id in emps}
    cr = creds.users()
    out = []
    for u in sorted(users, key=lambda u: u.name):
        c = cr.get(u.name)
        if u.path == SERVICE_PATH:
            cat = SERVICE
        elif u.name not in linked:
            cat = GENERIC
        elif c is not None and not c.password_enabled and active_keys(c):
            cat = PROGRAMMATIC
        else:
            continue
        out.append(NonHuman(f"IAM user:{u.name}", u.name, cat, linked.get(u.name)))
    return out


def _days(later: datetime, earlier: datetime) -> int:
    return (later - earlier) // timedelta(days=1)


@register_control
class AC05ServiceAccounts(Control[AC05Populations]):
    requires = ("identity", "hr", "identity_map")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC05Populations:
        assert sources.identity and sources.hr and sources.identity_map
        idp = sources.identity
        users, creds = idp.users(), idp.credential_report()
        idmap, roster = sources.identity_map.links(), sources.hr.roster()
        population = classify(users.value, creds.value, idmap.value, roster.value)
        return AC05Populations(
            users=users,
            roles=idp.roles(),
            authz=idp.authorization_details(),
            creds=creds,
            keys=idp.access_keys([a.name for a in population]),
            roster=roster,
            idmap=idmap,
            policy=ctx.config.credential_policy,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC05Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        return [
            iam_users_vs_credential_report("IPE-AC05-01", d.ipe_checks[0].description,
                                           pops.users, pops.creds),
            principals_vs_authorization_details("IPE-AC05-02", d.ipe_checks[1].description,
                                                pops.users, pops.roles, pops.authz),
            self._ipe_keys(pops),
            self._ipe_currency(pops),
        ]

    def _ipe_keys(self, pops: AC05Populations) -> IPECheckResult:
        cr = pops.creds.value.users()

        def stamp(d: datetime | None) -> str:
            return d.strftime("%Y-%m-%d %H:%M:%S") if d else "?"

        a, b = {}, {}
        for acct in pops.accounts:
            c = cr.get(acct.name)
            slots = active_keys(c) if c else []
            a[acct.name] = {"active": len(slots),
                            "created": ", ".join(sorted(stamp(s.rotated) for s in slots))}
            listed = [k for k in pops.keys.value.get(acct.name, []) if k.status == "Active"]
            b[acct.name] = {"active": len(listed),
                            "created": ", ".join(sorted(stamp(k.created) for k in listed))}
        return compare_fields(
            check_id="IPE-AC05-03",
            population="Access keys of non-human users",
            description=self.definition.ipe_checks[2].description,
            source_a=f"Credential report ({pops.creds.evidence.evidence_id})",
            records_a=a,
            source_b=f"iam:ListAccessKeys ({pops.keys.evidence.evidence_id})",
            records_b=b,
            fields=[("active", "active"), ("created", "created")],
            evidence_refs=[pops.creds.evidence.evidence_id, pops.keys.evidence.evidence_id],
        )

    def _ipe_currency(self, pops: AC05Populations) -> IPECheckResult:
        listed = pops.users.evidence.source_as_of or pops.users.evidence.completed_at
        gap = abs(listed - pops.as_of)
        limit = timedelta(hours=pops.policy.credential_report_max_age_hours)
        diffs = [] if gap <= limit else [Difference(
            key="credential report", side="Generated outside the allowed window",
            detail=(f"generated {pops.as_of:%Y-%m-%d %H:%M} UTC; ListUsers "
                    f"{listed:%Y-%m-%d %H:%M} UTC; limit {limit}"))]
        return IPECheckResult(
            check_id="IPE-AC05-04",
            population="Credential report",
            check_type=CheckType.ACCURACY,
            description=self.definition.ipe_checks[3].description,
            source_a=f"Credential report generated_at ({pops.creds.evidence.evidence_id})",
            source_b=f"ListUsers extraction ({pops.users.evidence.evidence_id})",
            count_a=1, count_b=1, matched=0 if diffs else 1, differences=diffs,
            evidence_refs=[pops.creds.evidence.evidence_id, pops.users.evidence.evidence_id])

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC05Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=a.key, label=a.name, fields={"Category": a.category})
                for a in pops.accounts]

    def population_tables(self, pops: AC05Populations, ctx: RunContext) -> list[Table]:
        cr = pops.creds.value.users()
        rows = []
        for a in pops.accounts:
            c = cr.get(a.name)
            ent = pops.authz.value.users.get(a.name)
            policies = ([p.rsplit("/", 1)[-1] for p in ent.managed_policy_arns]
                        + list(ent.groups) + list(ent.inline_policies)) if ent else []
            keys = active_keys(c) if c else []
            rows.append([
                a.name, a.category, pops.owner_tag(a.name) or "(none)",
                ", ".join(policies),
                "Yes" if c and c.password_enabled else "No",
                c.password_last_used if c else None,
                "; ".join(f"key {k.slot}: rotated {k.rotated:%Y-%m-%d}" if k.rotated
                          else f"key {k.slot}" for k in keys) or "(none)",
                "; ".join(f"key {k.slot}: {k.last_used:%Y-%m-%d}" if k.last_used
                          else f"key {k.slot}: never" for k in keys)])
        return [Table(
            title="Non-human IAM users (derived from system data)",
            columns=["User", "Category", "Owner tag", "Permissions", "Console password",
                     "Console last used (UTC)", "Active keys", "Key last used"],
            rows=rows,
            evidence_ids=[pops.users.evidence.evidence_id, pops.authz.evidence.evidence_id,
                          pops.creds.evidence.evidence_id, pops.keys.evidence.evidence_id],
            note=(f"Measured at credential report generation, {pops.as_of:%Y-%m-%d %H:%M} UTC. "
                  f"Policy: rotate keys within {pops.policy.access_key_max_age_days} days; "
                  f"disable keys unused for {pops.policy.unused_credential_days} days."))]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC05Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        a = pops.by_key[occurrence.key]
        c = pops.creds.value.users().get(a.name)
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._test_owner(a, pops))
        if "B" in attributes:
            out += self._test_keys(a, c, pops, "B")
        if "C" in attributes:
            out += self._test_keys(a, c, pops, "C")
        if "D" in attributes:
            out.append(self._test_console(a, c, pops))
        return out

    def _test_owner(self, a: NonHuman, pops: AC05Populations) -> AttributeResult:
        refs = (pops.authz.evidence.evidence_id, pops.roster.evidence.evidence_id)
        if a.category == PROGRAMMATIC:
            e = pops.emp(a.linked_emp_id)
            if e and e.status == "Active":
                return AttributeResult("A", Result.PASS, f"Linked to {e.full_name} ({e.email}), "
                                       "an active employee.", evidence_refs=refs)
            return AttributeResult("A", Result.EXCEPTION, "Linked employee is not active.",
                                   evidence_refs=refs)
        tag = pops.owner_tag(a.name)
        key = pops.policy.owner_tag
        if not tag:
            return AttributeResult("A", Result.EXCEPTION,
                                   f"{a.name} has no '{key}' tag; no accountable owner is "
                                   "documented.", evidence_refs=refs)
        e = pops.emp_by_email(tag)
        if e is None:
            return AttributeResult("A", Result.EXCEPTION,
                                   f"Owner tag '{tag}' does not match an employee in the HR "
                                   "roster.", evidence_refs=refs)
        if e.status != "Active":
            left = f" on {e.termination_date}" if e.termination_date else ""
            return AttributeResult("A", Result.EXCEPTION,
                                   f"Owner tag names {e.full_name} ({tag}), who is "
                                   f"{e.status.lower()}{left}; the account has no current owner.",
                                   evidence_refs=refs)
        return AttributeResult("A", Result.PASS, f"Owner tag: {e.full_name} ({tag}), "
                               f"{e.title}, active.", evidence_refs=refs)

    def _test_keys(self, a: NonHuman, c: CredentialStatus | None, pops: AC05Populations,
                   attr: str) -> list[AttributeResult]:
        refs = (pops.creds.evidence.evidence_id,)
        if c is None:
            return [AttributeResult(attr, Result.EXCEPTION, f"{a.name} is not in the credential "
                                    "report; key status cannot be determined.",
                                    evidence_refs=refs)]
        slots = active_keys(c)
        if not slots:
            return [AttributeResult(attr, Result.NA, "No active access keys.",
                                    evidence_refs=refs)]
        out = []
        for k in slots:
            sub = f"key {k.slot}"
            if k.rotated is None:
                out.append(AttributeResult(attr, Result.EXCEPTION, f"Active {sub} has no "
                                           "rotation date in the credential report.",
                                           sub_item=sub, evidence_refs=refs))
                continue
            if attr == "B":
                age, limit = _days(pops.as_of, k.rotated), pops.policy.access_key_max_age_days
                text = f"Active {sub} last rotated {k.rotated:%Y-%m-%d}: {age} days old"
                ok = age <= limit
                text += f" (policy {limit})."
            else:
                since = k.last_used or k.rotated
                idle, limit = _days(pops.as_of, since), pops.policy.unused_credential_days
                used = (f"last used {k.last_used:%Y-%m-%d}" if k.last_used
                        else f"never used since creation {k.rotated:%Y-%m-%d}")
                text = f"Active {sub} {used}: idle {idle} days (policy {limit})."
                ok = idle <= limit
            out.append(AttributeResult(attr, Result.PASS if ok else Result.EXCEPTION,
                                       text if ok else text + " Exception.",
                                       sub_item=sub, evidence_refs=refs))
        return out

    def _test_console(self, a: NonHuman, c: CredentialStatus | None,
                      pops: AC05Populations) -> AttributeResult:
        refs = (pops.creds.evidence.evidence_id,)
        if c is None:
            return AttributeResult("D", Result.EXCEPTION, f"{a.name} is not in the credential "
                                   "report.", evidence_refs=refs)
        if c.password_enabled:
            used = (f", last used {c.password_last_used:%Y-%m-%d %H:%M} UTC"
                    if c.password_last_used else ", never used")
            return AttributeResult("D", Result.EXCEPTION,
                                   f"Console password enabled on {a.category.lower()} account "
                                   f"{a.name}{used}.", evidence_refs=refs)
        return AttributeResult("D", Result.PASS, "Credential report: password_enabled false.",
                               evidence_refs=refs)
