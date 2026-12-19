"""AC-01 User access review."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import date
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    AuthorizationSnapshot,
    CredentialReport,
    DirectoryRole,
    DirectoryUser,
    Employee,
    IdentityLink,
    ReviewHeader,
    ReviewLine,
)
from itgc.controls._shared.iam import admin_sources
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import compare_fields, foot_total, reconcile_keys
from itgc.ipe.models import IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.engine.context import RunContext

SERVICE_PATH = "/service/"


def pkey(principal_type: str, name: str) -> str:
    return f"{principal_type}:{name}"


@dataclass
class AC01Populations:
    users: Sourced[list[DirectoryUser]]
    roles: Sourced[list[DirectoryRole]]
    authz: Sourced[AuthorizationSnapshot]
    creds: Sourced[CredentialReport]
    roster: Sourced[list[Employee]]
    idmap: Sourced[list[IdentityLink]]
    headers: Sourced[list[ReviewHeader]]
    lines: Sourced[list[ReviewLine]]

    # ---- derived lookups -------------------------------------------------
    @cached_property
    def in_scope_roles(self) -> list[DirectoryRole]:
        return [r for r in self.roles.value if not r.service_linked]

    @cached_property
    def current_keys(self) -> set[str]:
        return {pkey("user", u.name) for u in self.users.value} | {
            pkey("role", r.name) for r in self.in_scope_roles
        }

    @cached_property
    def employees(self) -> dict[str, Employee]:
        return {e.emp_id: e for e in self.roster.value}

    @cached_property
    def employees_by_email(self) -> dict[str, Employee]:
        return {e.email.lower(): e for e in self.roster.value}

    @cached_property
    def emp_by_iam_user(self) -> dict[str, Employee]:
        out = {}
        for link in self.idmap.value:
            if link.iam_user and link.emp_id in self.employees:
                out[link.iam_user] = self.employees[link.emp_id]
        return out

    @cached_property
    def headers_by_id(self) -> dict[str, ReviewHeader]:
        return {h.review_id: h for h in self.headers.value}

    def lines_for(self, review_id: str) -> list[ReviewLine]:
        return [ln for ln in self.lines.value if ln.review_id == review_id]

    def removal_explanation(self, key: str, as_at: date) -> str:
        """Why a principal that existed at `as_at` is absent from current IAM, if evidenced."""
        ptype, name = key.split(":", 1)
        emp = self.emp_by_iam_user.get(name) if ptype == "user" else None
        if emp and emp.termination_date:
            return (
                f"Employee {emp.emp_id} terminated {emp.termination_date.isoformat()} per HR "
                f"roster ({self.roster.evidence.evidence_id}); account since removed "
                "(timeliness tested under AC-02)."
            )
        for ln in self.lines.value:
            if (
                ln.principal_name == name
                and ln.principal_type == ptype
                and ln.decision == "Revoke"
                and ln.removal_date
                and ln.removal_date >= as_at
            ):
                return (
                    f"Removed {ln.removal_date.isoformat()} following Revoke decision in "
                    f"{ln.review_id} (ticket {ln.removal_ticket or 'none'}; "
                    f"{self.lines.evidence.evidence_id})."
                )
        return ""

    def principal_identity(self, ln: ReviewLine) -> tuple[str | None, str]:
        """(email of the person the access belongs to, basis) for independence testing."""
        if ln.principal_type == "user":
            emp = self.emp_by_iam_user.get(ln.principal_name)
            if emp:
                return emp.email.lower(), f"user of {emp.full_name} ({emp.emp_id})"
        return (ln.owner_email.lower() if ln.owner_email else None), "documented owner"

    def system_keys_at(self, as_at: date) -> set[str]:
        keys = {pkey("user", u.name) for u in self.users.value if u.created.date() <= as_at}
        keys |= {pkey("role", r.name) for r in self.in_scope_roles if r.created.date() <= as_at}
        return keys


@register_control
class AC01UserAccessReview(Control[AC01Populations]):
    requires = ("identity", "hr", "identity_map", "access_reviews")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC01Populations:
        assert sources.identity and sources.hr and sources.identity_map and sources.access_reviews
        idp, ar = sources.identity, sources.access_reviews
        return AC01Populations(
            users=idp.users(),
            roles=idp.roles(),
            authz=idp.authorization_details(),
            creds=idp.credential_report(),
            roster=sources.hr.roster(),
            idmap=sources.identity_map.links(),
            headers=ar.headers(),
            lines=ar.lines(),
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC01Populations, ctx: RunContext) -> list[IPECheckResult]:
        users, creds, authz = pops.users, pops.creds, pops.authz
        cr_users = creds.value.users()
        user_by_name = {u.name: u for u in users.value}
        lu = f"iam:ListUsers ({users.evidence.evidence_id})"
        cr = f"Credential report ({creds.evidence.evidence_id})"
        results: list[IPECheckResult] = []

        def timing(key: str, side: str) -> str:
            u = user_by_name.get(key)
            if u and side.startswith("In ListUsers") and u.created > creds.value.generated_at:
                return (
                    f"Timing: user created {u.created.isoformat()} after the credential report "
                    f"was generated {creds.value.generated_at.isoformat()}."
                )
            return ""

        results.append(
            reconcile_keys(
                check_id="IPE-AC01-01",
                population="IAM users",
                description=self.definition.ipe_checks[0].description,
                source_a=lu,
                keys_a=[u.name for u in users.value],
                source_b=cr + ", excluding <root_account>",
                keys_b=list(cr_users),
                only_in_a_label="In ListUsers, not in credential report",
                only_in_b_label="In credential report, not in ListUsers",
                explain=timing,
                evidence_refs=[users.evidence.evidence_id, creds.evidence.evidence_id],
            )
        )

        def same(field: str, a: object, b: object) -> bool:
            if field in ("created", "password_last_used"):
                return a == b  # both timezone-aware UTC datetimes or both None
            return a == b

        results.append(
            compare_fields(
                check_id="IPE-AC01-02",
                population="IAM users",
                description=self.definition.ipe_checks[1].description,
                source_a=lu,
                records_a={
                    u.name: {"created": u.created, "arn": u.arn,
                             "password_last_used": u.password_last_used}
                    for u in users.value
                },
                source_b=cr,
                records_b={
                    n: {"created": c.created, "arn": c.arn,
                        "password_last_used": c.password_last_used}
                    for n, c in cr_users.items()
                },
                fields=[("created", "created"), ("arn", "arn"),
                        ("password_last_used", "password_last_used")],
                equal=same,
                evidence_refs=[users.evidence.evidence_id, creds.evidence.evidence_id],
            )
        )

        snap = authz.value
        results.append(
            reconcile_keys(
                check_id="IPE-AC01-03",
                population="IAM users and roles",
                description=self.definition.ipe_checks[2].description,
                source_a=(f"iam:ListUsers + iam:ListRoles ({users.evidence.evidence_id}, "
                          f"{pops.roles.evidence.evidence_id})"),
                keys_a=[pkey("user", u.name) for u in users.value]
                + [pkey("role", r.name) for r in pops.roles.value],
                source_b=f"iam:GetAccountAuthorizationDetails ({authz.evidence.evidence_id})",
                keys_b=[pkey("user", n) for n in snap.users]
                + [pkey("role", n) for n in snap.roles],
                only_in_a_label="Listed, no entitlement detail",
                only_in_b_label="Entitlement detail, not listed",
                evidence_refs=[users.evidence.evidence_id, pops.roles.evidence.evidence_id,
                               authz.evidence.evidence_id],
            )
        )

        for h in sorted(pops.headers.value, key=lambda h: h.review_id):
            results.append(
                foot_total(
                    check_id=f"IPE-AC01-04/{h.review_id}",
                    population=f"Review listing {h.review_id}",
                    description=self.definition.ipe_checks[3].description,
                    source_a=f"Review header stated count ({pops.headers.evidence.evidence_id})",
                    reported_total=h.listing_record_count,
                    source_b=f"Review line items ({pops.lines.evidence.evidence_id})",
                    detail_count=len(pops.lines_for(h.review_id)),
                    key=h.review_id,
                    evidence_refs=[pops.headers.evidence.evidence_id,
                                   pops.lines.evidence.evidence_id],
                )
            )

        for h in sorted(pops.headers.value, key=lambda h: h.review_id):
            as_at = h.listing_extract_date

            def explain(key: str, side: str, as_at: date = as_at) -> str:
                if side.startswith("In review listing"):
                    return pops.removal_explanation(key, as_at)
                return ""

            def detail(key: str, side: str, as_at: date = as_at) -> str:
                ptype, name = key.split(":", 1)
                if ptype == "user" and name in user_by_name:
                    return f"IAM CreateDate {user_by_name[name].created.isoformat()}"
                role = next((r for r in pops.in_scope_roles if r.name == name), None)
                if role:
                    return f"IAM CreateDate {role.created.isoformat()}"
                return "Not present in current IAM"

            results.append(
                reconcile_keys(
                    check_id=f"IPE-AC01-05/{h.review_id}",
                    population=f"Review listing {h.review_id}",
                    description=self.definition.ipe_checks[4].description,
                    source_a=(
                        f"IAM principals existing at {as_at.isoformat()} "
                        f"({users.evidence.evidence_id}, {pops.roles.evidence.evidence_id})"
                    ),
                    keys_a=sorted(pops.system_keys_at(as_at)),
                    source_b=f"Review listing ({pops.lines.evidence.evidence_id})",
                    keys_b=[pkey(ln.principal_type, ln.principal_name)
                            for ln in pops.lines_for(h.review_id)],
                    only_in_a_label="In system at extract date, not in review listing",
                    only_in_b_label="In review listing, not in system",
                    explain=explain,
                    detail=detail,
                    evidence_refs=[users.evidence.evidence_id, pops.roles.evidence.evidence_id,
                                   pops.lines.evidence.evidence_id,
                                   pops.roster.evidence.evidence_id],
                )
            )

        humans = [u.name for u in users.value if u.path != SERVICE_PATH]
        mapped = [
            link.iam_user for link in pops.idmap.value
            if link.iam_user and link.emp_id in pops.employees
        ]
        user_keys = {u.name for u in users.value}

        def explain_map(key: str, side: str) -> str:
            if side.startswith("In identity map") and key not in user_keys:
                return pops.removal_explanation(pkey("user", key), date.min)
            return ""

        r6 = reconcile_keys(
            check_id="IPE-AC01-06",
            population="Human IAM users",
            description=self.definition.ipe_checks[5].description,
            source_a=(f"IAM users with path other than {SERVICE_PATH} "
                      f"({users.evidence.evidence_id})"),
            keys_a=humans,
            source_b=(f"Identity correlation register ({pops.idmap.evidence.evidence_id}) "
                      f"joined to HR roster ({pops.roster.evidence.evidence_id})"),
            keys_b=mapped,
            only_in_a_label="IAM user with no employee mapping",
            only_in_b_label="In identity map, not a current IAM user",
            explain=explain_map,
            evidence_refs=[users.evidence.evidence_id, pops.idmap.evidence.evidence_id,
                           pops.roster.evidence.evidence_id],
        )
        results.append(r6)
        return results

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC01Populations, ctx: RunContext) -> list[Occurrence]:
        period = ctx.config.period
        out = []
        for h in sorted(pops.headers.value, key=lambda h: h.quarter_end):
            if not period.contains(h.quarter_end):
                continue
            out.append(
                Occurrence(
                    key=h.review_id,
                    label=f"{h.period_label} user access review",
                    fields={
                        "Quarter end": h.quarter_end,
                        "Listing extracted": h.listing_extract_date,
                        "Listing count": h.listing_record_count,
                        "Reviewer of record": h.reviewer_of_record_email,
                        "Sign-off date": h.signoff_date,
                    },
                )
            )
        return out

    def population_tables(self, pops: AC01Populations, ctx: RunContext) -> list[Table]:
        snap = pops.authz.value
        creds = pops.creds.value.users()
        headers = sorted(pops.headers.value, key=lambda h: h.quarter_end)
        listed: dict[str, set[str]] = {
            h.review_id: {pkey(ln.principal_type, ln.principal_name)
                          for ln in pops.lines_for(h.review_id)}
            for h in headers
        }

        def listing_flags(key: str, created: date) -> list[str]:
            out = []
            for h in headers:
                if created > h.listing_extract_date:
                    out.append("n/a (created after extract)")
                else:
                    out.append("Yes" if key in listed[h.review_id] else "NO")
            return out

        rows = []
        for u in sorted(pops.users.value, key=lambda u: u.name):
            c = creds.get(u.name)
            keys = 0
            if c:
                keys = int(c.access_key_1_active) + int(c.access_key_2_active)
            admin = admin_sources(snap, "user", u.name)
            rows.append([
                "User (service)" if u.path == SERVICE_PATH else "User",
                u.name, u.arn, u.created,
                ("Yes" if c.password_enabled else "No") if c else "Not in credential report",
                ("Yes" if c.mfa_active else "No") if c else "",
                keys,
                "; ".join(snap.effective_policy_names(u.name)),
                u.password_last_used,
                "Yes: " + ", ".join(admin) if admin else "No",
                *listing_flags(pkey("user", u.name), u.created.date()),
            ])
        for r in sorted(pops.in_scope_roles, key=lambda r: r.name):
            admin = admin_sources(snap, "role", r.name)
            rows.append([
                "Role", r.name, r.arn, r.created, "n/a", "n/a", "n/a",
                "; ".join(snap.role_policy_names(r.name)), None,
                "Yes: " + ", ".join(admin) if admin else "No",
                *listing_flags(pkey("role", r.name), r.created.date()),
            ])
        ev = [pops.users.evidence.evidence_id, pops.roles.evidence.evidence_id,
              pops.authz.evidence.evidence_id, pops.creds.evidence.evidence_id,
              pops.lines.evidence.evidence_id]
        principals = Table(
            title="IAM principals in scope (current state at extraction)",
            columns=["Type", "Name", "ARN", "Created (UTC)", "Console password", "MFA active",
                     "Active access keys", "Effective policies (direct, group, inline)",
                     "Console last used (UTC)", "Admin-equivalent"]
            + [f"In {h.review_id} listing" for h in headers],
            rows=rows,
            evidence_ids=ev,
            note=("Admin-equivalent: any attached, inline or group-inherited policy allowing "
                  "Action * on Resource * without conditions. 'NO' in a listing column means "
                  "the principal existed at the extract date but was omitted from the listing."),
        )

        removed_rows = []
        removed = sorted(
            {pkey(ln.principal_type, ln.principal_name) for ln in pops.lines.value}
            - pops.current_keys
        )
        for key in removed:
            ptype, name = key.split(":", 1)
            in_reviews = [h.review_id for h in headers if key in listed[h.review_id]]
            removed_rows.append([
                ptype.title(), name, ", ".join(in_reviews),
                pops.removal_explanation(key, date.min) or "UNEXPLAINED",
            ])
        removed_table = Table(
            title="Principals in review listings but no longer in IAM",
            columns=["Type", "Name", "Appears in listings", "Basis for removal"],
            rows=removed_rows,
            evidence_ids=[pops.lines.evidence.evidence_id, pops.roster.evidence.evidence_id],
        )

        exclusions = Table(
            title="Scope exclusions",
            columns=["Type", "Name", "Path", "Reason"],
            rows=[["Role", r.name, r.path,
                   "AWS service-linked role: managed by AWS, cannot be assigned to people."]
                  for r in sorted(pops.roles.value, key=lambda r: r.name) if r.service_linked],
            evidence_ids=[pops.roles.evidence.evidence_id],
        )

        occ_rows = []
        for h in headers:
            lns = pops.lines_for(h.review_id)
            occ_rows.append([
                h.review_id, h.period_label, h.quarter_end, h.listing_extract_date,
                h.listing_record_count, len(lns), h.reviewer_of_record_email, h.signoff_date,
                h.signoff_by_email, sum(1 for ln in lns if ln.decision == "Revoke"),
                "Yes" if ctx.config.period.contains(h.quarter_end) else "No (outside period)",
            ])
        occurrences = Table(
            title="Control occurrences: quarterly review instances (sampling population)",
            columns=["Review ID", "Period", "Quarter end", "Listing extracted", "Stated count",
                     "Line items", "Reviewer of record", "Sign-off date", "Signed off by",
                     "Revoke decisions", "In audit period"],
            rows=occ_rows,
            evidence_ids=[pops.headers.evidence.evidence_id, pops.lines.evidence.evidence_id],
        )
        return [occurrences, principals, removed_table, exclusions]

    # -------------------------------------------------------------------- tests
    def test(
        self, occurrence: Occurrence, pops: AC01Populations, ctx: RunContext,
        attributes: list[str],
    ) -> list[AttributeResult]:
        h = pops.headers_by_id[occurrence.key]
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._test_timely(h, pops, ctx))
        if "B" in attributes:
            out.extend(self._test_independence(h, pops))
        if "C" in attributes:
            out.extend(self._test_removal(h, pops, ctx))
        return out

    def _test_timely(self, h: ReviewHeader, pops: AC01Populations, ctx: RunContext
                     ) -> AttributeResult:
        sla = ctx.config.sla.access_review_signoff_days
        ref = (pops.headers.evidence.evidence_id,)
        if h.signoff_date is None:
            return AttributeResult("A", Result.EXCEPTION, "No sign-off evidenced for the review.",
                                   evidence_refs=ref)
        days = (h.signoff_date - h.quarter_end).days
        text = (f"Signed off {h.signoff_date.isoformat()} by {h.signoff_by_email}, {days} "
                f"calendar day(s) after quarter end {h.quarter_end.isoformat()} "
                f"(requirement: within {sla}).")
        if days < 0:
            return AttributeResult("A", Result.EXCEPTION,
                                   text + " Sign-off precedes the end of the quarter reviewed.",
                                   evidence_refs=ref)
        if days > sla:
            return AttributeResult("A", Result.EXCEPTION,
                                   text + f" Exceeds requirement by {days - sla} day(s).",
                                   evidence_refs=ref)
        return AttributeResult("A", Result.PASS, text, evidence_refs=ref)

    def _test_independence(self, h: ReviewHeader, pops: AC01Populations
                           ) -> list[AttributeResult]:
        refs = (pops.lines.evidence.evidence_id, pops.idmap.evidence.evidence_id,
                pops.roster.evidence.evidence_id)
        lines = pops.lines_for(h.review_id)
        out: list[AttributeResult] = []
        for ln in lines:
            reviewer = ln.reviewer_email.lower()
            who, basis = pops.principal_identity(ln)
            if who and reviewer == who:
                out.append(AttributeResult(
                    "B", Result.EXCEPTION,
                    f"{ln.reviewer_email} certified {ln.principal_type} {ln.principal_name} "
                    f"({basis}) on {ln.decision_date.isoformat()} with decision "
                    f"'{ln.decision}': reviewer certified their own access.",
                    sub_item=ln.principal_name, evidence_refs=refs))
                continue
            if ln.owner_email and reviewer == ln.owner_email.lower() and who != reviewer:
                out.append(AttributeResult(
                    "B", Result.EXCEPTION,
                    f"{ln.reviewer_email} certified {ln.principal_name}, for which they are the "
                    "documented owner.",
                    sub_item=ln.principal_name, evidence_refs=refs))
                continue
            emp = pops.employees_by_email.get(reviewer)
            if emp is None:
                out.append(AttributeResult(
                    "B", Result.EXCEPTION,
                    f"Reviewer {ln.reviewer_email} not found in the HR roster.",
                    sub_item=ln.principal_name, evidence_refs=refs))
            elif emp.termination_date and emp.termination_date < ln.decision_date:
                out.append(AttributeResult(
                    "B", Result.EXCEPTION,
                    f"Reviewer {ln.reviewer_email} was terminated "
                    f"{emp.termination_date.isoformat()}, before the decision date "
                    f"{ln.decision_date.isoformat()}.",
                    sub_item=ln.principal_name, evidence_refs=refs))
        if not out:
            reviewers = sorted({ln.reviewer_email for ln in lines})
            out.append(AttributeResult(
                "B", Result.PASS,
                f"All {len(lines)} line item(s) compared: no reviewer certified their own access "
                f"or access they own; reviewer(s) {', '.join(reviewers)} active per HR roster.",
                evidence_refs=refs))
        return out

    def _test_removal(self, h: ReviewHeader, pops: AC01Populations, ctx: RunContext
                      ) -> list[AttributeResult]:
        sla = ctx.config.sla.access_review_removal_business_days
        as_of = pops.users.evidence.source_as_of
        as_of_txt = as_of.date().isoformat() if as_of else "extraction"
        revokes = [ln for ln in pops.lines_for(h.review_id) if ln.decision == "Revoke"]
        if not revokes:
            return [AttributeResult("C", Result.NA,
                                    "No access was flagged for removal in this review.",
                                    evidence_refs=(pops.lines.evidence.evidence_id,))]
        out = []
        for ln in revokes:
            key = pkey(ln.principal_type, ln.principal_name)
            refs = (pops.lines.evidence.evidence_id,
                    (pops.users if ln.principal_type == "user" else pops.roles)
                    .evidence.evidence_id)
            issues: list[str] = []
            facts = [f"Revoke decided {ln.decision_date.isoformat()}"]
            if not ln.removal_ticket:
                issues.append("no removal ticket")
            else:
                facts.append(f"ticket {ln.removal_ticket}")
            if ln.removal_date is None:
                issues.append("no removal date evidenced")
            else:
                bd = ctx.calendar.business_days_between(ln.decision_date, ln.removal_date)
                facts.append(f"removed {ln.removal_date.isoformat()} ({bd} business day(s); "
                             f"SLA {sla})")
                if bd > sla:
                    issues.append(f"removal took {bd} business days, exceeding the {sla}-day SLA "
                                  f"by {bd - sla}")
                if bd < 0:
                    issues.append("removal date precedes the decision date")
            still_present = key in pops.current_keys
            if still_present:
                issues.append(f"reperformance: {ln.principal_type} {ln.principal_name} still "
                              f"exists in IAM as at {as_of_txt}")
            else:
                facts.append(f"reperformed: absent from IAM as at {as_of_txt}")
            text = f"{ln.principal_name}: " + "; ".join(facts) + "."
            if issues:
                out.append(AttributeResult("C", Result.EXCEPTION,
                                           text + " Exception: " + "; ".join(issues) + ".",
                                           sub_item=ln.principal_name, evidence_refs=refs))
            else:
                out.append(AttributeResult("C", Result.PASS, text, sub_item=ln.principal_name,
                                           evidence_refs=refs))
        return out
