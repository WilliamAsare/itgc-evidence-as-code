"""AC-06 Authentication configuration."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    AuditLog,
    CredentialReport,
    DirectoryUser,
    OrgMember,
    OrgSettings,
    PasswordPolicy,
)
from itgc.controls._shared.ipe_common import iam_users_vs_credential_report
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import compare_fields, foot_total
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuthenticationPolicy
    from itgc.engine.context import RunContext

AWS = "AWS"
GITHUB = "GitHub"
POLICY_EVENTS = {"UpdateAccountPasswordPolicy", "DeleteAccountPasswordPolicy"}
CLASSES = [("require_uppercase", "uppercase"), ("require_lowercase", "lowercase"),
           ("require_numbers", "numbers"), ("require_symbols", "symbols")]


@dataclass
class AC06Populations:
    policy: Sourced[PasswordPolicy]
    summary: Sourced[dict[str, int]]
    users: Sourced[list[DirectoryUser]]
    creds: Sourced[CredentialReport]
    iam_changes: Sourced[AuditLog]
    org: Sourced[OrgSettings] | None
    no_2fa: Sourced[list[OrgMember]] | None
    standard: AuthenticationPolicy
    period_start: datetime

    @property
    def account_id(self) -> str:
        root = next((r for r in self.creds.value.rows if r.is_root), None)
        return root.arn.split(":")[4] if root else "(unknown)"

    @property
    def root_mfa(self) -> bool | None:
        root = next((r for r in self.creds.value.rows if r.is_root), None)
        return root.mfa_active if root else None

    def console_without_mfa(self) -> list[str]:
        return sorted(r.user for r in self.creds.value.users().values()
                      if r.password_enabled and not r.mfa_active)

    def console_users(self) -> list[str]:
        return sorted(r.user for r in self.creds.value.users().values() if r.password_enabled)


def describe(p: PasswordPolicy) -> str:
    if not p.exists:
        return "No password policy set (AWS default: 8 characters, no complexity)."
    classes = [n for f, n in CLASSES if getattr(p, f)]
    return (f"Minimum length {p.minimum_length}; requires {', '.join(classes) or 'no classes'}; "
            f"max age {p.max_age_days or 'none'}; reuse prevention "
            f"{p.reuse_prevention or 'none'}.")


def _sentence(gaps: list[str]) -> str:
    text = "; ".join(gaps)
    return text[:1].upper() + text[1:] + "."


@register_control
class AC06Authentication(Control[AC06Populations]):
    requires = ("identity", "audit_log", "code_host")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC06Populations:
        assert sources.identity and sources.audit_log
        idp, cfg = sources.identity, ctx.config
        start = datetime.combine(cfg.period.start, time.min, tzinfo=UTC)
        gh = sources.code_host
        return AC06Populations(
            policy=idp.password_policy(),
            summary=idp.account_summary(),
            users=idp.users(),
            creds=idp.credential_report(),
            # Same window as AC-02 and AC-04, so the evidence is shared.
            iam_changes=sources.audit_log.identity_changes(start, ctx.as_of),
            org=gh.org_settings() if gh else None,
            no_2fa=gh.members_without_2fa() if gh else None,
            standard=cfg.authentication,
            period_start=start,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC06Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        users_ev, sum_ev = pops.users.evidence.evidence_id, pops.summary.evidence.evidence_id
        count = foot_total(
            check_id="IPE-AC06-01", population="IAM users",
            description=d.ipe_checks[0].description,
            source_a=f"Account summary Users ({sum_ev})",
            reported_total=pops.summary.value.get("Users", 0),
            source_b=f"iam:ListUsers ({users_ev})", detail_count=len(pops.users.value),
            key="Users", evidence_refs=[sum_ev, users_ev])
        count.check_type = CheckType.COMPLETENESS
        cr_ev = pops.creds.evidence.evidence_id
        root = compare_fields(
            check_id="IPE-AC06-03", population="Root user MFA",
            description=d.ipe_checks[2].description,
            source_a=f"Account summary AccountMFAEnabled ({sum_ev})",
            records_a={"root": {"mfa": bool(pops.summary.value.get("AccountMFAEnabled"))}},
            source_b=f"Credential report <root_account> mfa_active ({cr_ev})",
            records_b={"root": {"mfa": pops.root_mfa}},
            fields=[("mfa", "mfa")], evidence_refs=[sum_ev, cr_ev])
        out = [
            count,
            iam_users_vs_credential_report("IPE-AC06-02", d.ipe_checks[1].description,
                                           pops.users, pops.creds),
            root,
            self._ipe_policy_changes(pops),
        ]
        if pops.org is not None:
            out.append(self._ipe_github(pops))
        return out

    def _ipe_policy_changes(self, pops: AC06Populations) -> IPECheckResult:
        log, ev = pops.iam_changes.value, pops.iam_changes.evidence.evidence_id
        changes = [e for e in log.events if e.event_name in POLICY_EVENTS]
        diffs = [Difference(
            key=e.event_id, side="Password policy changed after the period started",
            detail=f"{e.event_name} by {e.actor} at {e.event_time:%Y-%m-%d %H:%M} UTC")
            for e in changes]
        if not log.covers_query:
            diffs.append(Difference(
                key="CloudTrail coverage", side="Log does not cover the period start",
                detail=(f"events retained from {log.coverage_start:%Y-%m-%d}; period starts "
                        f"{log.query_start:%Y-%m-%d}")))
        return IPECheckResult(
            check_id="IPE-AC06-04", population="AWS password policy",
            check_type=CheckType.COMPLETENESS,
            description=self.definition.ipe_checks[3].description,
            source_a=f"GetAccountPasswordPolicy ({pops.policy.evidence.evidence_id})",
            source_b=(f"CloudTrail IAM events {log.query_start:%Y-%m-%d} to "
                      f"{log.query_end:%Y-%m-%d} ({ev})"),
            count_a=1, count_b=len(log.events), matched=0 if diffs else 1, differences=diffs,
            evidence_refs=[pops.policy.evidence.evidence_id, ev],
            alternative_procedures=list(self.definition.ipe_checks[3].alternative_procedures))

    def _ipe_github(self, pops: AC06Populations) -> IPECheckResult:
        assert pops.org is not None and pops.no_2fa is not None
        org, members = pops.org.value, pops.no_2fa.value
        diffs = []
        if org.two_factor_required is None:
            diffs.append(Difference(
                key=org.login, side="Security settings not returned",
                detail="two_factor_requirement_enabled is missing: the token is not an "
                       "organization owner."))
        elif org.two_factor_required and members:
            diffs.extend(Difference(
                key=m.login, side="Member without 2FA although 2FA is required",
                detail="GitHub removes such members when 2FA is required; the settings and "
                       "the member listing disagree.") for m in members)
        refs = [pops.org.evidence.evidence_id, pops.no_2fa.evidence.evidence_id]
        return IPECheckResult(
            check_id="IPE-AC06-05", population="GitHub organization settings",
            check_type=CheckType.ACCURACY,
            description=self.definition.ipe_checks[4].description,
            source_a=f"GET /orgs/{org.login} ({refs[0]})",
            source_b=f"Members with 2FA disabled ({refs[1]})",
            count_a=1, count_b=len(members), matched=0 if diffs else 1, differences=diffs,
            evidence_refs=refs)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC06Populations, ctx: RunContext) -> list[Occurrence]:
        out = [Occurrence(key=f"{AWS} account:{pops.account_id}",
                          label=f"AWS account {pops.account_id}", fields={"System": AWS})]
        if pops.org is not None:
            out.append(Occurrence(key=f"{GITHUB} organization:{pops.org.value.login}",
                                  label=f"GitHub organization {pops.org.value.login}",
                                  fields={"System": GITHUB}))
        return out

    def population_tables(self, pops: AC06Populations, ctx: RunContext) -> list[Table]:
        s, p = pops.standard, pops.policy.value

        def req(flag: bool) -> str:
            return "Required" if flag else "Not required"

        def yn(flag: bool) -> str:
            return "Yes" if flag else "No"

        rows: list[list[object]] = [
            ["AWS", "Password policy set", "Yes", yn(p.exists)],
            ["AWS", "Minimum password length", s.password_min_length, p.minimum_length],
        ]
        rows += [["AWS", f"Requires {name}", req(getattr(s, f)), yn(getattr(p, f))]
                 for f, name in CLASSES]
        rows += [
            ["AWS", "Maximum password age (days)", s.password_max_age_days or "Not required",
             p.max_age_days or "None"],
            ["AWS", "Password reuse prevention", s.password_reuse_prevention or "Not required",
             p.reuse_prevention or "None"],
            ["AWS", "Root user MFA", req(s.require_mfa), yn(bool(pops.root_mfa))],
            ["AWS", "Console users without MFA", "0" if s.require_mfa else "Not required",
             len(pops.console_without_mfa())],
        ]
        ev = [pops.policy.evidence.evidence_id, pops.summary.evidence.evidence_id,
              pops.creds.evidence.evidence_id]
        if pops.org is not None:
            o = pops.org.value
            rows.append(["GitHub", "Organization requires 2FA", req(s.require_github_2fa),
                         "Unknown" if o.two_factor_required is None
                         else yn(o.two_factor_required)])
            ev.append(pops.org.evidence.evidence_id)
        return [Table(
            title="Authentication settings compared to the company standard",
            columns=["System", "Setting", "Company standard", "Configured"],
            rows=rows, evidence_ids=ev,
            note=("Settings as extracted; IPE-AC06-04 shows whether they represent the "
                  "whole period."))]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC06Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        system = occurrence.fields["System"]
        out: list[AttributeResult] = []
        for a in attributes:
            if (a in "ABC") != (system == AWS):
                out.append(AttributeResult(a, Result.NA, f"Not applicable to {system}."))
            elif a == "A":
                out.append(self._test_complexity(pops))
            elif a == "B":
                out.append(self._test_rotation(pops))
            elif a == "C":
                out.extend(self._test_mfa(pops))
            elif a == "D":
                out.append(self._test_github_2fa(pops))
        return out

    def _test_complexity(self, pops: AC06Populations) -> AttributeResult:
        s, p = pops.standard, pops.policy.value
        refs = (pops.policy.evidence.evidence_id,)
        if not p.exists:
            return AttributeResult("A", Result.EXCEPTION, describe(p), evidence_refs=refs)
        gaps = []
        if (p.minimum_length or 0) < s.password_min_length:
            gaps.append(f"minimum length {p.minimum_length} is below the standard's "
                        f"{s.password_min_length}")
        gaps += [f"{name} not required" for f, name in CLASSES
                 if getattr(s, f) and not getattr(p, f)]
        if gaps:
            return AttributeResult("A", Result.EXCEPTION, _sentence(gaps),
                                   evidence_refs=refs)
        return AttributeResult("A", Result.PASS, describe(p), evidence_refs=refs)

    def _test_rotation(self, pops: AC06Populations) -> AttributeResult:
        s, p = pops.standard, pops.policy.value
        refs = (pops.policy.evidence.evidence_id,)
        if s.password_max_age_days is None and s.password_reuse_prevention is None:
            return AttributeResult("B", Result.NA, "The standard requires neither rotation nor "
                                   "a reuse history.", evidence_refs=refs)
        gaps = []
        if s.password_max_age_days is not None and (
                p.max_age_days is None or p.max_age_days > s.password_max_age_days):
            gaps.append("passwords never expire" if p.max_age_days is None else
                        f"maximum age {p.max_age_days} days")
            gaps[-1] += f" (standard: at most {s.password_max_age_days} days)"
        if s.password_reuse_prevention is not None and (
                (p.reuse_prevention or 0) < s.password_reuse_prevention):
            gaps.append("previous passwords can be reused" if not p.reuse_prevention else
                        f"only {p.reuse_prevention} previous password(s) remembered")
            gaps[-1] += f" (standard: {s.password_reuse_prevention})"
        if gaps:
            return AttributeResult("B", Result.EXCEPTION, _sentence(gaps),
                                   evidence_refs=refs)
        return AttributeResult("B", Result.PASS,
                               f"Passwords expire after {p.max_age_days or '(not required)'} "
                               f"days; last {p.reuse_prevention or '(not required)'} cannot be "
                               "reused.", evidence_refs=refs)

    def _test_mfa(self, pops: AC06Populations) -> list[AttributeResult]:
        refs = (pops.summary.evidence.evidence_id, pops.creds.evidence.evidence_id)
        if not pops.standard.require_mfa:
            return [AttributeResult("C", Result.NA, "The standard does not require MFA.",
                                    evidence_refs=refs)]
        out = []
        if not pops.root_mfa:
            out.append(AttributeResult("C", Result.EXCEPTION, "Root user has no MFA.",
                                       sub_item="<root_account>", evidence_refs=refs))
        cr = pops.creds.value.users()
        for name in pops.console_without_mfa():
            last = cr[name].password_last_used
            used = f"last console sign-in {last:%Y-%m-%d}" if last else "console never used"
            out.append(AttributeResult(
                "C", Result.EXCEPTION, f"Console password enabled without MFA ({used}).",
                sub_item=name, evidence_refs=refs))
        if not out:
            out.append(AttributeResult(
                "C", Result.PASS, f"Root user and all {len(pops.console_users())} console "
                "users have MFA active.", evidence_refs=refs))
        return out

    def _test_github_2fa(self, pops: AC06Populations) -> AttributeResult:
        assert pops.org is not None
        o, refs = pops.org.value, (pops.org.evidence.evidence_id,)
        if not pops.standard.require_github_2fa:
            return AttributeResult("D", Result.NA, "The standard does not require GitHub 2FA.",
                                   evidence_refs=refs)
        if o.two_factor_required is None:
            return AttributeResult("D", Result.EXCEPTION, "The 2FA requirement could not be "
                                   "observed (see IPE-AC06-05).", evidence_refs=refs)
        if not o.two_factor_required:
            n = len(pops.no_2fa.value) if pops.no_2fa else 0
            return AttributeResult(
                "D", Result.EXCEPTION,
                f"two_factor_requirement_enabled is false: members can join and remain without "
                f"2FA ({n} currently without it).", evidence_refs=refs)
        return AttributeResult("D", Result.PASS, "two_factor_requirement_enabled is true.",
                               evidence_refs=refs)
