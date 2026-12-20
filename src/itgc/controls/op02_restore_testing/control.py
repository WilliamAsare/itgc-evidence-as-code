"""OP-02 Backup restore testing."""

from __future__ import annotations

import calendar
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    BackupJob,
    BackupSelection,
    Incident,
    RestoreJob,
    RestoreJobs,
    RestoreTest,
)
from itgc.controls.base import Control
from itgc.controls.op01_backup_monitoring.control import resource_name
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.calendar import BusinessCalendar
    from itgc.engine.context import RunContext

BAD_VALIDATION = {"FAILED", "TIMED_OUT"}


def windows(period: AuditPeriod, months: int) -> list[tuple[date, date]]:
    """Consecutive policy windows of `months` months from the period start."""
    out = []
    n = 0
    start = period.start
    while start <= period.end:
        n += 1
        m = period.start.month - 1 + months * n
        y, mo = period.start.year + m // 12, m % 12 + 1
        nxt = date(y, mo, min(period.start.day, calendar.monthrange(y, mo)[1]))
        out.append((start, min(nxt - timedelta(days=1), period.end)))
        start = nxt
    return out


def window_key(resource_arn: str, w: tuple[date, date]) -> str:
    return f"{resource_name(resource_arn)} {w[0]} to {w[1]}"


@dataclass
class RequiredTest:
    key: str
    resource_arn: str
    window: tuple[date, date]
    selection: BackupSelection


@dataclass
class Support:
    """A logged test and what AWS Backup and the job history say about it."""

    test: RestoreTest
    job: RestoreJob | None
    backup: BackupJob | None  # the backup that produced the recovery point
    problems: list[str]

    @property
    def supported(self) -> bool:
        return not self.problems


@dataclass
class OP02Populations:
    tests: Sourced[list[RestoreTest]]
    restores: Sourced[RestoreJobs]
    selections: Sourced[list[BackupSelection]]
    history: Sourced[list[BackupJob]]
    incidents: Sourced[list[Incident]]
    period: AuditPeriod
    frequency_months: int
    review_days: int

    @cached_property
    def windows(self) -> list[tuple[date, date]]:
        return windows(self.period, self.frequency_months)

    @cached_property
    def required(self) -> dict[str, RequiredTest]:
        out: dict[str, RequiredTest] = {}
        for sel in self.selections.value:
            assigned = sel.created_at.date() if sel.created_at else self.period.start
            for arn in sel.resources:
                for w in self.windows:
                    if w[0] >= assigned:
                        k = window_key(arn, w)
                        out.setdefault(k, RequiredTest(k, arn, w, sel))
        return out

    @cached_property
    def recovery_points(self) -> dict[str, BackupJob]:
        return {j.recovery_point_arn: j for j in self.history.value if j.recovery_point_arn}

    def support(self, t: RestoreTest, window: tuple[date, date] | None = None) -> Support:
        problems = []
        job = self.restores.value.get(t.restore_job_id) if t.restore_job_id else None
        rp = t.recovery_point_arn or (job.recovery_point_arn if job else None)
        backup = self.recovery_points.get(rp or "")
        if not t.restore_job_id:
            problems.append("no restore job recorded")
        elif job is None:
            problems.append(f"restore job {t.restore_job_id} not found in AWS Backup")
        else:
            if t.recovery_point_arn and job.recovery_point_arn != t.recovery_point_arn:
                problems.append(f"restore job {job.job_id} restored a different recovery point")
            if window and not window[0] <= job.created_at.date() <= window[1]:
                problems.append(f"restore job {job.job_id} created {job.created_at:%Y-%m-%d}, "
                                "outside the window")
        if backup is None:
            problems.append("recovery point not traceable to a backup in the job history")
        elif backup.resource_arn != t.resource_arn:
            problems.append(f"recovery point is a backup of {resource_name(backup.resource_arn)}")
        return Support(t, job, backup, problems)

    def tests_for(self, req: RequiredTest) -> list[Support]:
        return [self.support(t, req.window)
                for t in sorted(self.tests.value, key=lambda t: (t.test_date, t.test_id))
                if t.resource_arn == req.resource_arn
                and req.window[0] <= t.test_date <= req.window[1]]

    @cached_property
    def incident_ids(self) -> set[str]:
        return {i.incident_id.upper() for i in self.incidents.value}


@register_control
class OP02RestoreTesting(Control[OP02Populations]):
    requires = ("backup", "backup_report", "restore_tests", "incidents")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> OP02Populations:
        assert sources.backup and sources.backup_report and sources.restore_tests
        assert sources.incidents
        tests = sources.restore_tests.tests()
        rules = sources.backup.rules()
        cfg = ctx.config
        return OP02Populations(
            tests=tests,
            restores=sources.backup.restore_jobs(
                [t.restore_job_id for t in tests.value if t.restore_job_id]),
            selections=sources.backup.selections([r.plan_id for r in rules.value]),
            history=sources.backup_report.jobs(), incidents=sources.incidents.incidents(),
            period=cfg.period, frequency_months=cfg.restore_testing.frequency_months,
            review_days=cfg.restore_testing.review_business_days)

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: OP02Populations, ctx: RunContext) -> list[IPECheckResult]:
        return [self._ipe_log(pops), self._ipe_restores(pops), self._ipe_scope(pops)]

    def _result(self, i: int, population: str, a: str, b: str, na: int, nb: int,
                diffs: list[Difference], refs: list[str], ctype: CheckType) -> IPECheckResult:
        d = self.definition.ipe_checks[i]
        bad = {x.key for x in diffs if not x.explained}
        return IPECheckResult(
            check_id=d.id, population=population, check_type=ctype, description=d.description,
            source_a=a, source_b=b, count_a=na, count_b=nb, matched=max(min(na, nb) - len(bad), 0),
            differences=diffs, evidence_refs=refs,
            alternative_procedures=list(d.alternative_procedures))

    def _ipe_log(self, pops: OP02Populations) -> IPECheckResult:
        ev = pops.tests.evidence
        params = ev.parameters or {}
        diffs: list[Difference] = []
        frm, to = params.get("tested_from"), params.get("tested_to")
        if frm is None or to is None:
            diffs.append(Difference("Extract parameters", "Window not documented",
                                    "tested_from / tested_to not provided"))
        elif date.fromisoformat(str(frm)) > pops.period.start or \
                date.fromisoformat(str(to)) < pops.period.end:
            diffs.append(Difference("Extract parameters", "Window does not cover the period",
                                    f"log {frm} to {to}"))
        diffs += [Difference(k, "Duplicate test ID", f"{n} rows")
                  for k, n in Counter(t.test_id.upper() for t in pops.tests.value).items()
                  if n > 1]
        for t in pops.tests.value:
            missing = [n for n, v in (("restore job", t.restore_job_id),
                                      ("recovery point", t.recovery_point_arn)) if not v]
            if missing:
                diffs.append(Difference(t.test_id, "Test without system reference",
                                        f"no {' or '.join(missing)} recorded"))
        n = len(pops.tests.value)
        return self._result(0, "Restore test log", f"Log rows ({ev.evidence_id})",
                            f"Report parameters and field rules ({ev.evidence_id})", n, n,
                            diffs, [ev.evidence_id], CheckType.INTEGRITY)

    def _ipe_restores(self, pops: OP02Populations) -> IPECheckResult:
        start = datetime.combine(pops.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(pops.period.end, time.max, tzinfo=UTC)
        logged = {t.restore_job_id: t for t in pops.tests.value if t.restore_job_id}
        diffs: list[Difference] = []
        for jid, t in sorted(logged.items()):
            job = pops.restores.value.get(jid)
            if job is None:
                diffs.append(Difference(jid, "Logged restore job not found in AWS Backup",
                                        f"test {t.test_id} on {t.test_date}"))
                continue
            for name, a, b in (("recovery point", t.recovery_point_arn, job.recovery_point_arn),
                               ("date", t.test_date, job.created_at.date())):
                if a and a != b:
                    diffs.append(Difference(jid, f"Field differs: {name}",
                                            f"log {a}; AWS Backup {b}"))
        refs_by_incident = {(i.related_ref or "").lower(): i for i in pops.incidents.value}
        in_period = [j for j in pops.restores.value.listed if start <= j.created_at <= end]
        for j in in_period:
            if j.job_id in logged:
                continue
            inc = refs_by_incident.get(j.job_id.lower())
            diffs.append(Difference(
                j.job_id, "Restore job in AWS Backup, not in the test log",
                f"{j.status} created {j.created_at:%Y-%m-%d %H:%M} UTC from {j.recovery_point_arn}",
                f"Operational restore under {inc.incident_id} ({inc.title}); not a test."
                if inc else ""))
        rv, lv = pops.restores.evidence.evidence_id, pops.tests.evidence.evidence_id
        return self._result(
            1, "Restore jobs", f"Restore test log ({lv})",
            f"AWS Backup restore jobs ({rv})", len(logged), len(in_period), diffs,
            [lv, rv, pops.incidents.evidence.evidence_id], CheckType.ACCURACY)

    def _ipe_scope(self, pops: OP02Populations) -> IPECheckResult:
        diffs = [Difference(f"{s.name} ({s.selection_id})", "Assignment by tag or condition",
                            "Resources cannot be expanded from the API")
                 for s in pops.selections.value if s.conditional]
        assigned = {a for s in pops.selections.value for a in s.resources}
        logged = {t.resource_arn for t in pops.tests.value}
        for arn in sorted(logged - assigned):
            diffs.append(Difference(resource_name(arn), "Tested, not assigned to a backup plan",
                                    arn))
        for arn in sorted(assigned - logged):
            diffs.append(Difference(resource_name(arn), "Assigned, never tested",
                                    f"{arn}: every window is in the population",
                                    "Untested windows are tested as exceptions under A."))
        sv, lv = pops.selections.evidence.evidence_id, pops.tests.evidence.evidence_id
        return self._result(
            2, "Resources requiring restore tests",
            f"Resources assigned to backup plans ({sv})", f"Resources in the test log ({lv})",
            len(assigned), len(logged), diffs, [sv, lv], CheckType.COMPLETENESS)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: OP02Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=r.key, label=r.key, fields={
            "Resource": resource_name(r.resource_arn), "Window start": r.window[0],
            "Window end": r.window[1], "Tests logged": len(pops.tests_for(r))})
            for r in pops.required.values()]

    def population_tables(self, pops: OP02Populations, ctx: RunContext) -> list[Table]:
        req = [[resource_name(r.resource_arn), r.window[0], r.window[1], r.selection.name,
                ", ".join(s.test.test_id for s in pops.tests_for(r)) or "(none)"]
               for r in sorted(pops.required.values(), key=lambda r: (r.resource_arn, r.window))]
        log = []
        for t in sorted(pops.tests.value, key=lambda t: t.test_date):
            s = pops.support(t)
            log.append([t.test_id, resource_name(t.resource_arn), t.test_date, t.result,
                        t.restore_job_id or "", s.job.status if s.job else "(not found)",
                        (s.job.validation_status or "") if s.job else "",
                        s.backup.created_at if s.backup else None, t.performed_by_email,
                        t.reviewed_by_email or "", t.reviewed_at, t.issue_ref or ""])
        jobs = [[j.job_id, j.created_at, j.status, j.validation_status or "",
                 j.recovery_point_arn, j.created_resource_arn or "",
                 "Yes" if j.testing_plan_arn else "No"]
                for j in sorted(pops.restores.value.listed, key=lambda j: j.created_at)]
        rv, lv = pops.restores.evidence.evidence_id, pops.tests.evidence.evidence_id
        return [
            Table(title=f"Restore tests required (every {pops.frequency_months} months per "
                        "backed-up resource)",
                  columns=["Resource", "Window start", "Window end", "Backup assignment",
                           "Tests logged"],
                  rows=req, evidence_ids=[pops.selections.evidence.evidence_id, lv]),
            Table(title="Restore test log agreed to AWS Backup",
                  columns=["Test", "Resource", "Date", "Logged result", "Restore job",
                           "AWS status", "AWS validation", "Backup restored (UTC)",
                           "Performed by", "Reviewed by", "Reviewed on", "Issue"],
                  rows=log, evidence_ids=[lv, rv, pops.history.evidence.evidence_id]),
            Table(title="AWS Backup restore jobs (ListRestoreJobs)",
                  columns=["Restore job", "Created (UTC)", "Status", "Validation",
                           "Recovery point", "Created resource", "Restore testing plan"],
                  rows=jobs, evidence_ids=[rv]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: OP02Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        req = pops.required[occurrence.key]
        found = pops.tests_for(req)
        good = [s for s in found if s.supported]
        refs = (pops.tests.evidence.evidence_id, pops.restores.evidence.evidence_id,
                pops.history.evidence.evidence_id)
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._performed(req, found, good, refs))
        if "B" in attributes:
            out.append(self._documented(good, pops, ctx.calendar,
                                        (*refs, pops.incidents.evidence.evidence_id)))
        return out

    def _performed(self, req: RequiredTest, found: list[Support], good: list[Support],
                   refs: tuple[str, ...]) -> AttributeResult:
        span = f"{req.window[0]} to {req.window[1]}"
        if not found:
            return AttributeResult("A", Result.EXCEPTION, f"No restore test of "
                                   f"{resource_name(req.resource_arn)} logged for {span}.",
                                   evidence_refs=refs)
        if not good:
            why = "; ".join(f"{s.test.test_id}: {', '.join(s.problems)}" for s in found)
            return AttributeResult("A", Result.EXCEPTION, f"No logged test is supported by "
                                   f"AWS Backup ({why}).", evidence_refs=refs)
        s = good[-1]
        assert s.job is not None and s.backup is not None
        return AttributeResult(
            "A", Result.PASS, f"{s.test.test_id} on {s.test.test_date}: restore job "
            f"{s.job.job_id} restored the backup of {s.backup.created_at:%Y-%m-%d %H:%M} UTC "
            f"(job {s.backup.job_id}).", evidence_refs=refs)

    def _documented(self, good: list[Support], pops: OP02Populations, cal: BusinessCalendar,
                    refs: tuple[str, ...]) -> AttributeResult:
        if not good:
            return AttributeResult("B", Result.NA, "No supported test to assess (see A).",
                                   evidence_refs=refs)
        gaps = []
        for s in good[:-1]:
            if s.test.result == "Fail" and (s.test.issue_ref or "").upper() \
                    not in pops.incident_ids:
                gaps.append(f"failed test {s.test.test_id} has no incident")
        last = good[-1]
        t, job = last.test, last.job
        assert job is not None
        if t.result != "Pass":
            gaps.append(f"the last test in the window ({t.test_id}) failed and was not retested")
        if job.status != "COMPLETED":
            gaps.append(f"restore job {job.job_id} ended {job.status}"
                        + (f" ({job.status_message})" if job.status_message else "")
                        + (", but the log records Pass" if t.result == "Pass" else ""))
        if job.validation_status in BAD_VALIDATION:
            gaps.append(f"AWS Backup validation {job.validation_status}")
        if not (t.validation_performed or "").strip():
            gaps.append("no validation documented")
        if not t.reviewed_by_email or not t.reviewed_at:
            gaps.append("not reviewed")
        elif t.reviewed_by_email.lower() == t.performed_by_email.lower():
            gaps.append(f"reviewed by the tester ({t.performed_by_email})")
        else:
            n = cal.business_days_between(t.test_date, t.reviewed_at)
            if n > pops.review_days:
                gaps.append(f"reviewed {n} business days after the test")
        if gaps:
            text = "; ".join(gaps)
            return AttributeResult("B", Result.EXCEPTION, text[:1].upper() + text[1:] + ".",
                                   evidence_refs=refs)
        failed = [s.test for s in good[:-1] if s.test.result == "Fail"]
        note = (f" Earlier failed test(s) {', '.join(x.test_id for x in failed)} followed up "
                f"under {', '.join(x.issue_ref or '' for x in failed)}." if failed else "")
        return AttributeResult(
            "B", Result.PASS, f"{t.test_id}: Pass ({t.validation_performed}); restore job "
            f"COMPLETED; reviewed by {t.reviewed_by_email} on {t.reviewed_at}.{note}",
            evidence_refs=refs)
