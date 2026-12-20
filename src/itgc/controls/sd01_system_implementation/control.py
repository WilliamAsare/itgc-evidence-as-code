"""SD-01 New system implementation."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import Employee, Release, ReleaseRecord
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod, ReleasePolicy
    from itgc.engine.context import RunContext

IN_SCOPE_TYPES = {"New system", "Major release"}
WENT_LIVE = {"Live", "Rolled back"}
_SEMVER = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)$")


def version(tag: str | None) -> tuple[int, int, int] | None:
    m = _SEMVER.match((tag or "").strip())
    return (int(m[1]), int(m[2]), int(m[3])) if m else None


def is_major(tag: str | None) -> bool:
    v = version(tag)
    return v is not None and v[0] > 0 and v[1:] == (0, 0)


@dataclass
class Implementation:
    """One item of the population: a register entry, a GitHub major release, or both."""

    key: str
    system: str
    record: ReleaseRecord | None
    release: Release | None
    note: str = ""  # why it is in the population when the register does not say so

    @property
    def go_live(self) -> date | None:
        if self.record is not None:
            return self.record.go_live_date
        return self.release.published_at.date() if self.release and \
            self.release.published_at else None

    @property
    def kind(self) -> str:
        return self.record.release_type if self.record else "Major release (GitHub only)"


@dataclass
class SD01Populations:
    register: Sourced[list[ReleaseRecord]]
    releases: dict[str, Sourced[list[Release]]]  # production repository -> releases
    roster: Sourced[list[Employee]]
    period: AuditPeriod
    policy: ReleasePolicy

    def in_period(self, d: date | None) -> bool:
        return d is not None and self.period.start <= d <= self.period.end

    @cached_property
    def github_majors(self) -> list[Release]:
        return [r for rs in self.releases.values() for r in rs.value
                if not r.draft and not r.prerelease and is_major(r.tag)
                and r.published_at and self.in_period(r.published_at.date())]

    def record_for(self, r: Release) -> ReleaseRecord | None:
        return next((x for x in self.register.value
                     if (x.repository or "").lower() == r.repo.lower()
                     and version(x.version) == version(r.tag)), None)

    def release_for(self, x: ReleaseRecord) -> Release | None:
        if not x.repository:
            return None
        rs = self.releases.get(x.repository)
        return next((r for r in (rs.value if rs else []) if version(r.tag) == version(x.version)
                     and not r.draft), None)

    @cached_property
    def items(self) -> dict[str, Implementation]:
        out: dict[str, Implementation] = {}
        for x in self.register.value:
            if x.release_type in IN_SCOPE_TYPES and x.status in WENT_LIVE and \
                    self.in_period(x.go_live_date):
                out[x.release_id] = Implementation(x.release_id, x.system, x,
                                                   self.release_for(x))
        for r in self.github_majors:
            rec = self.record_for(r)
            if rec is not None and rec.release_id in out:
                continue
            if rec is not None and rec.status != "Cancelled":
                out[rec.release_id] = Implementation(
                    rec.release_id, rec.system, rec, r,
                    f"Recorded as {rec.release_type.lower()} ({rec.status}); {r.tag} is a "
                    "major version: added to the population.")
            else:
                k = f"{r.repo} {r.tag}"
                why = ("Not in the register" if rec is None else
                       f"Register {rec.release_id} says cancelled, but it was released")
                out[k] = Implementation(k, r.repo, None, r, f"{why}: added to the population.")
        return out

    @cached_property
    def people(self) -> dict[str, Employee]:
        return {e.email.lower(): e for e in self.roster.value}


def _who(p: SD01Populations, email: str) -> str:
    e = p.people.get(email.lower())
    return f"{email} ({e.title}, {e.department})" if e else email


@register_control
class SD01SystemImplementation(Control[SD01Populations]):
    requires = ("release_register", "code_host", "hr")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> SD01Populations:
        assert sources.release_register and sources.code_host and sources.hr
        return SD01Populations(
            register=sources.release_register.releases(),
            releases={r: sources.code_host.releases(r)
                      for r in ctx.config.github.production_repos},
            roster=sources.hr.roster(), period=ctx.config.period,
            policy=ctx.config.release_management)

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: SD01Populations, ctx: RunContext) -> list[IPECheckResult]:
        return [self._ipe_register(pops), self._ipe_github(pops), self._ipe_dates(pops),
                self._ipe_people(pops)]

    def _result(self, i: int, population: str, a: str, b: str, na: int, nb: int,
                diffs: list[Difference], refs: list[str], ctype: CheckType) -> IPECheckResult:
        d = self.definition.ipe_checks[i]
        bad = {x.key for x in diffs if not x.explained}
        return IPECheckResult(
            check_id=d.id, population=population, check_type=ctype, description=d.description,
            source_a=a, source_b=b, count_a=na, count_b=nb, matched=min(na, nb) - len(bad),
            differences=diffs, evidence_refs=refs,
            alternative_procedures=list(d.alternative_procedures))

    def _gh_refs(self, pops: SD01Populations) -> list[str]:
        return [s.evidence.evidence_id for s in pops.releases.values()]

    def _ipe_register(self, pops: SD01Populations) -> IPECheckResult:
        ev = pops.register.evidence
        rows = pops.register.value
        diffs: list[Difference] = []
        params = ev.parameters or {}
        frm, to = params.get("go_live_from"), params.get("go_live_to")
        if frm is None or to is None:
            diffs.append(Difference("Register parameters", "Window not documented",
                                    "go_live_from / go_live_to not provided"))
        elif date.fromisoformat(str(frm)) > pops.period.start or \
                date.fromisoformat(str(to)) < pops.period.end:
            diffs.append(Difference("Register parameters", "Register does not cover the period",
                                    f"register {frm} to {to}"))
        seen: set[str] = set()
        for x in rows:
            if x.release_id.upper() in seen:
                diffs.append(Difference(x.release_id, "Duplicate ID", x.system))
            seen.add(x.release_id.upper())
            for what, by, at in (("UAT sign-off", x.uat_signed_off_by_email, x.uat_signed_off_at),
                                 ("Go-live approval", x.go_live_approved_by_email,
                                  x.go_live_approved_at),
                                 ("Conversion validation", x.conversion_validated_by_email,
                                  x.conversion_validated_at)):
                if bool(by) != bool(at):
                    diffs.append(Difference(x.release_id, f"{what} incomplete",
                                            "who without when, or when without who"))
        return self._result(0, "Project and release register", f"Register rows ({ev.evidence_id})",
                            f"Register parameters and field rules ({ev.evidence_id})", len(rows),
                            len(rows), diffs, [ev.evidence_id], CheckType.INTEGRITY)

    def _ipe_github(self, pops: SD01Populations) -> IPECheckResult:
        diffs: list[Difference] = []
        for r in sorted(pops.github_majors, key=lambda r: (r.repo, r.tag)):
            x = pops.record_for(r)
            if x is None:
                diffs.append(Difference(f"{r.repo} {r.tag}", "Major release not in the register",
                                        f"published {r.published_at:%Y-%m-%d} by {r.author}",
                                        "Added to the population."))
            elif x.release_type not in IN_SCOPE_TYPES or x.status not in WENT_LIVE:
                diffs.append(Difference(x.release_id, "Major release recorded as minor or "
                                        "not live", f"{r.repo} {r.tag}: register says "
                                        f"{x.release_type}, {x.status}",
                                        "Added to the population."))
        prod = {p.lower() for p in pops.releases}
        listed = [x for x in pops.register.value if x.repository
                  and x.repository.lower() in prod and x.release_type in IN_SCOPE_TYPES
                  and x.status in WENT_LIVE and pops.in_period(x.go_live_date)]
        for x in listed:
            if pops.release_for(x) is None:
                diffs.append(Difference(x.release_id, "Register release not on GitHub",
                                        f"{x.repository} {x.version or '(no version)'}"))
        refs = [pops.register.evidence.evidence_id, *self._gh_refs(pops)]
        return self._result(
            1, "Major releases of production repositories",
            f"GitHub major releases published in the period ({', '.join(self._gh_refs(pops))})",
            f"Register major releases of those repositories "
            f"({pops.register.evidence.evidence_id})", len(pops.github_majors), len(listed),
            diffs, refs, CheckType.COMPLETENESS)

    def _ipe_dates(self, pops: SD01Populations) -> IPECheckResult:
        both = [i for i in pops.items.values() if i.record and i.release and
                i.release.published_at]
        diffs = []
        tol = pops.policy.date_tolerance_days
        for i in both:
            assert i.record and i.release and i.release.published_at
            gap = abs((i.record.go_live_date - i.release.published_at.date()).days)
            if gap > tol:
                diffs.append(Difference(i.key, "Go-live date differs from the release date",
                                        f"register {i.record.go_live_date}; GitHub "
                                        f"{i.release.published_at:%Y-%m-%d} ({gap} days)"))
        return self._result(
            2, "Releases in the register and on GitHub", f"Register go-live dates "
            f"({pops.register.evidence.evidence_id})",
            f"GitHub release dates ({', '.join(self._gh_refs(pops))}), tolerance {tol} days",
            len(both), len(both), diffs,
            [pops.register.evidence.evidence_id, *self._gh_refs(pops)], CheckType.ACCURACY)

    def _ipe_people(self, pops: SD01Populations) -> IPECheckResult:
        emails = sorted({e for i in pops.items.values() if i.record for e in (
            i.record.uat_signed_off_by_email, i.record.go_live_approved_by_email,
            i.record.conversion_validated_by_email) if e})
        diffs = [Difference(e, "Not in the HR roster", "department and role cannot be assessed")
                 for e in emails if e.lower() not in pops.people]
        return self._result(
            3, "People signing off releases", f"Sign-offs in the register "
            f"({pops.register.evidence.evidence_id})",
            f"HR roster ({pops.roster.evidence.evidence_id})", len(emails),
            len(emails) - len(diffs), diffs,
            [pops.register.evidence.evidence_id, pops.roster.evidence.evidence_id],
            CheckType.ACCURACY)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: SD01Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=i.key, label=f"{i.key} {i.system}",
                           fields={"System": i.system, "Type": i.kind,
                                   "Version": (i.record.version if i.record else None)
                                   or (i.release.tag if i.release else "(none)"),
                                   "Go-live": i.go_live, "Note": i.note})
                for i in pops.items.values()]

    def population_tables(self, pops: SD01Populations, ctx: RunContext) -> list[Table]:
        reg = [[x.release_id, x.system, x.repository, x.version, x.release_type, x.status,
                x.go_live_date, "Yes" if x.data_conversion else "No",
                "Yes" if x.release_id in pops.items else "No"] for x in pops.register.value]
        gh = [[r.repo, r.tag, r.published_at, "Yes" if is_major(r.tag) else "No",
               "Draft" if r.draft else "Pre-release" if r.prerelease else "Published",
               r.author] for rs in pops.releases.values() for r in rs.value]
        return [
            Table(title="Project and release register",
                  columns=["Release", "System", "Repository", "Version", "Type", "Status",
                           "Go-live", "Data conversion", "In population"],
                  rows=reg, evidence_ids=[pops.register.evidence.evidence_id]),
            Table(title="GitHub releases of production repositories",
                  columns=["Repository", "Tag", "Published (UTC)", "Major version", "State",
                           "Author"], rows=gh, evidence_ids=self._gh_refs(pops)),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: SD01Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        i = pops.items[occurrence.key]
        refs = tuple([pops.register.evidence.evidence_id, *self._gh_refs(pops)])
        x = i.record
        out: list[AttributeResult] = []
        if x is None:
            text = (f"{i.key} was released on GitHub on {i.go_live} with no register entry: "
                    "{}.")
            for a, what in (("A", "no user acceptance sign-off"), ("B", "no go-live approval"),
                            ("C", "not known whether data was converted or validated")):
                if a in attributes:
                    out.append(AttributeResult(a, Result.EXCEPTION, text.format(what),
                                               evidence_refs=refs))
            return out
        prefs = (*refs, pops.roster.evidence.evidence_id)
        if "A" in attributes:
            out.append(self._uat(x, pops, prefs))
        if "B" in attributes:
            out.append(self._approval(x, pops, refs))
        if "C" in attributes:
            out.append(self._conversion(x, refs))
        return out

    @staticmethod
    def _uat(x: ReleaseRecord, pops: SD01Populations, refs: tuple[str, ...]) -> AttributeResult:
        by, at = x.uat_signed_off_by_email, x.uat_signed_off_at
        if not by or not at:
            return AttributeResult("A", Result.EXCEPTION, "No UAT sign-off recorded.",
                                   evidence_refs=refs)
        gaps = []
        if at > x.go_live_date:
            gaps.append(f"signed off {at}, after go-live on {x.go_live_date}")
        e = pops.people.get(by.lower())
        it = {d.lower() for d in pops.policy.it_departments}
        if e is None:
            gaps.append(f"signer {by} is not in the HR roster")
        elif e.department.lower() in it:
            gaps.append(f"signed off by {_who(pops, by)}, not a business user")
        if gaps:
            text = "; ".join(gaps)
            return AttributeResult("A", Result.EXCEPTION, text[:1].upper() + text[1:] + ".",
                                   evidence_refs=refs)
        return AttributeResult("A", Result.PASS, f"UAT signed off by {_who(pops, by)} on {at}, "
                               f"before go-live on {x.go_live_date}.", evidence_refs=refs)

    @staticmethod
    def _approval(x: ReleaseRecord, pops: SD01Populations,
                  refs: tuple[str, ...]) -> AttributeResult:
        by, at = x.go_live_approved_by_email, x.go_live_approved_at
        if not by or not at:
            return AttributeResult("B", Result.EXCEPTION, "No go-live approval recorded.",
                                   evidence_refs=refs)
        gaps = []
        if at > x.go_live_date:
            gaps.append(f"approved {at}, after go-live on {x.go_live_date}")
        allowed = {a.lower() for a in pops.policy.go_live_approvers}
        if allowed and by.lower() not in allowed:
            gaps.append(f"approver {by} is not an authorized go-live approver")
        if gaps:
            text = "; ".join(gaps)
            return AttributeResult("B", Result.EXCEPTION, text[:1].upper() + text[1:] + ".",
                                   evidence_refs=refs)
        return AttributeResult("B", Result.PASS, f"Go-live approved by {by} on {at}, before "
                               f"go-live on {x.go_live_date}.", evidence_refs=refs)

    @staticmethod
    def _conversion(x: ReleaseRecord, refs: tuple[str, ...]) -> AttributeResult:
        if not x.data_conversion:
            return AttributeResult("C", Result.NA, "No data converted.", evidence_refs=refs)
        by, at = x.conversion_validated_by_email, x.conversion_validated_at
        ref = f" ({x.conversion_ref})" if x.conversion_ref else ""
        if not by or not at:
            return AttributeResult("C", Result.EXCEPTION, f"Data converted{ref}; no validation "
                                   "recorded.", evidence_refs=refs)
        if at > x.go_live_date:
            return AttributeResult("C", Result.EXCEPTION, f"Data converted{ref}; validated by "
                                   f"{by} on {at}, after go-live on {x.go_live_date}.",
                                   evidence_refs=refs)
        return AttributeResult("C", Result.PASS, f"Data converted{ref}; validated by {by} on "
                               f"{at}, before go-live on {x.go_live_date}.",
                               evidence_refs=refs)
