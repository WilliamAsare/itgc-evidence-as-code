"""OP-01 Backup monitoring."""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.aws_backup import API_JOB_HISTORY_DAYS
from itgc.adapters.capabilities import (
    AuditLog,
    BackupJob,
    BackupRule,
    BackupSelection,
    Incident,
)
from itgc.controls._shared.ipe_common import incident_export_integrity
from itgc.controls._shared.schedules import UnsupportedSchedule, cron_times
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.calendar import BusinessCalendar
    from itgc.engine.context import RunContext

LINK_DAYS = 7  # an incident naming the resource within this many days refers to the failure
MATCH_SLACK = timedelta(minutes=60)  # beyond the start window, for job creation delays
CHANGE_EVENTS = {"CreateBackupPlan", "UpdateBackupPlan", "DeleteBackupPlan",
                 "CreateBackupSelection", "DeleteBackupSelection"}
UNFINISHED = {"CREATED", "PENDING", "RUNNING", "ABORTING"}


def resource_name(arn: str) -> str:
    """arn:aws:rds:...:db:ledger-prod -> ledger-prod; arn:aws:s3:::bucket -> bucket."""
    return arn.rsplit(":", 1)[-1].rsplit("/", 1)[-1] or arn


def run_key(resource_arn: str, due: datetime) -> str:
    return f"{resource_name(resource_arn)} {due.astimezone(UTC):%Y-%m-%d %H:%M}"


def _fmt(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


@dataclass
class BackupRun:
    """One backup due under a plan rule (or one on-demand backup) and the jobs for it."""

    key: str
    resource_arn: str
    rule: BackupRule | None  # None: on-demand or unscheduled
    due: datetime  # scheduled time, or job creation time when not scheduled
    jobs: list[BackupJob] = field(default_factory=list)
    scheduled: bool = True

    @property
    def final(self) -> BackupJob | None:
        return max(self.jobs, key=lambda j: j.created_at) if self.jobs else None

    @property
    def status(self) -> str:
        f = self.final
        if f is None:
            return "Missed"
        if f.state == "COMPLETED":
            return "Completed"
        if f.state in UNFINISHED:
            return "Not finished"
        return f"Failed ({f.state})"

    @property
    def succeeded(self) -> bool:
        return self.status == "Completed"

    @property
    def failed_at(self) -> datetime:
        f = self.final
        return (f.completed_at or f.created_at) if f else self.due

    @property
    def kind(self) -> str:
        if self.rule is not None:
            return "Scheduled"
        return "On-demand" if self.final and self.final.plan_id is None else "Unscheduled"


@dataclass
class OP01Populations:
    report: Sourced[list[BackupJob]]
    api_jobs: Sourced[list[BackupJob]]
    rules: Sourced[list[BackupRule]]
    selections: Sourced[list[BackupSelection]]
    changes: Sourced[AuditLog]
    incidents: Sourced[list[Incident]]
    period: AuditPeriod
    sla_days: int
    extracted_at: datetime

    @property
    def window(self) -> tuple[datetime, datetime]:
        return (datetime.combine(self.period.start, time.min, tzinfo=UTC),
                datetime.combine(self.period.end, time.max, tzinfo=UTC))

    @property
    def expected(self) -> dict[str, BackupRun]:
        return self._schedule[0]

    @property
    def schedule_issues(self) -> list[Difference]:
        return self._schedule[1]

    @cached_property
    def _schedule(self) -> tuple[dict[str, BackupRun], list[Difference]]:
        """Runs due under each plan rule for each assigned resource, in the period."""
        issues: list[Difference] = []
        start, end = self.window
        out: dict[str, BackupRun] = {}
        rules_by_plan: dict[str, list[BackupRule]] = {}
        for r in self.rules.value:
            rules_by_plan.setdefault(r.plan_id, []).append(r)
        for sel in self.selections.value:
            if sel.conditional:
                issues.append(Difference(
                    f"{sel.name} ({sel.selection_id})", "Selection uses tags or conditions",
                    "Resources cannot be expanded from the API; their runs are taken from the "
                    "job history only."))
            for rule in rules_by_plan.get(sel.plan_id, []):
                if not rule.schedule:
                    continue
                since = max([start, *(d for d in (sel.created_at, rule.plan_created_at) if d)])
                try:
                    dues = cron_times(rule.schedule, since, end, rule.timezone)
                except UnsupportedSchedule as exc:
                    issues.append(Difference(f"{rule.plan_name}/{rule.rule_name}",
                                                   "Schedule not evaluated", str(exc)))
                    continue
                for arn in sel.resources:
                    for due in dues:
                        k = run_key(arn, due)
                        out.setdefault(k, BackupRun(k, arn, rule, due))
        return out, issues

    @cached_property
    def period_jobs(self) -> list[BackupJob]:
        start, end = self.window
        return [j for j in self.report.value if start <= j.created_at <= end]

    @cached_property
    def runs(self) -> dict[str, BackupRun]:
        runs = {k: BackupRun(r.key, r.resource_arn, r.rule, r.due)
                for k, r in self.expected.items()}
        index: dict[tuple[str, str], list[BackupRun]] = {}
        for r in runs.values():
            assert r.rule is not None
            index.setdefault((r.resource_arn, r.rule.rule_id), []).append(r)
        for lst in index.values():
            lst.sort(key=lambda r: r.due)
        for j in sorted(self.period_jobs, key=lambda j: j.created_at):
            cands = index.get((j.resource_arn, j.rule_id or ""), [])
            i = bisect_right([r.due for r in cands], j.created_at) - 1
            if i >= 0:
                r = cands[i]
                assert r.rule is not None
                limit = timedelta(minutes=r.rule.start_window_minutes) + MATCH_SLACK
                if j.created_at - r.due <= limit:
                    r.jobs.append(j)
                    continue
            kind = "on-demand" if j.plan_id is None else "unscheduled"
            k = f"{resource_name(j.resource_arn)} {kind} {j.created_at:%Y-%m-%d %H:%M}"
            runs[k] = BackupRun(k, j.resource_arn, None, j.created_at, [j], scheduled=False)
        return runs

    def incident_for(self, run: BackupRun) -> Incident | None:
        ids = {j.job_id.lower() for j in run.jobs}
        names = {run.resource_arn.lower(), resource_name(run.resource_arn).lower()}
        by_job = [i for i in self.incidents.value if (i.related_ref or "").lower() in ids]
        if by_job:
            return min(by_job, key=lambda i: i.opened_at)
        start = run.due - timedelta(hours=1)
        near = [i for i in self.incidents.value if (i.related_ref or "").lower() in names
                and start <= i.opened_at <= run.failed_at + timedelta(days=LINK_DAYS)]
        return min(near, key=lambda i: i.opened_at) if near else None

    def recovered_at(self, run: BackupRun) -> datetime | None:
        """Completion of the next successful backup of the resource after the failure."""
        done = [j.completed_at or j.created_at for j in self.report.value
                if j.resource_arn == run.resource_arn and j.state == "COMPLETED"
                and j.created_at > run.due and j not in run.jobs]
        return min(done) if done else None


@register_control
class OP01BackupMonitoring(Control[OP01Populations]):
    requires = ("backup", "backup_report", "incidents", "audit_log")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> OP01Populations:
        assert sources.backup and sources.backup_report and sources.incidents
        assert sources.audit_log
        rules = sources.backup.rules()
        start = datetime.combine(ctx.config.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(ctx.config.period.end, time.max, tzinfo=UTC)
        api = sources.backup.recent_jobs()
        return OP01Populations(
            report=sources.backup_report.jobs(), api_jobs=api, rules=rules,
            selections=sources.backup.selections([r.plan_id for r in rules.value]),
            changes=sources.audit_log.backup_changes(start, end),
            incidents=sources.incidents.incidents(), period=ctx.config.period,
            sla_days=ctx.config.sla.backup_failure_resolution_business_days,
            extracted_at=api.evidence.source_as_of or api.evidence.completed_at)

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: OP01Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        return [self._ipe_report(pops), self._ipe_schedule(pops), self._ipe_changes(pops),
                incident_export_integrity("IPE-OP01-04", d.ipe_checks[3].description,
                                          pops.incidents, pops.period.start, pops.period.end,
                                          d.ipe_checks[3].alternative_procedures)]

    def _result(self, i: int, population: str, a: str, b: str, na: int, nb: int,
                diffs: list[Difference], refs: list[str], ctype: CheckType) -> IPECheckResult:
        d = self.definition.ipe_checks[i]
        bad = {x.key for x in diffs if not x.explained}
        return IPECheckResult(
            check_id=d.id, population=population, check_type=ctype, description=d.description,
            source_a=a, source_b=b, count_a=na, count_b=nb, matched=min(na, nb) - len(bad),
            differences=diffs, evidence_refs=refs,
            alternative_procedures=list(d.alternative_procedures))

    def _ipe_report(self, pops: OP01Populations) -> IPECheckResult:
        rep, api = pops.report.evidence, pops.api_jobs.evidence
        params = rep.parameters or {}
        diffs: list[Difference] = []
        frm, to = params.get("created_from"), params.get("created_to")
        report_end: datetime | None = None
        if frm is None or to is None:
            diffs.append(Difference("Report parameters", "Window not documented",
                                    "created_from / created_to not provided"))
        else:
            f, t = date.fromisoformat(str(frm)), date.fromisoformat(str(to))
            report_end = datetime.combine(t, time.max, tzinfo=UTC)
            if f > pops.period.start or t < pops.period.end:
                diffs.append(Difference("Report parameters", "History does not cover the period",
                                        f"history {f} to {t}; period {pops.period.start} to "
                                        f"{pops.period.end}"))
        since = pops.extracted_at - timedelta(days=API_JOB_HISTORY_DAYS)
        a = {j.job_id: j for j in pops.api_jobs.value if j.created_at >= since}
        b = {j.job_id: j for j in pops.report.value if j.created_at >= since}
        for k in sorted(set(a) - set(b)):
            j = a[k]
            after = report_end is not None and j.created_at > report_end
            diffs.append(Difference(
                k, "In AWS Backup, not in the job history",
                f"{resource_name(j.resource_arn)} {j.state} created {_fmt(j.created_at)}",
                "Created after the history's last day." if after else ""))
        for k in sorted(set(b) - set(a)):
            j = b[k]
            diffs.append(Difference(k, "In the job history, not in AWS Backup",
                                    f"{resource_name(j.resource_arn)} {j.state} created "
                                    f"{_fmt(j.created_at)}"))
        for k in sorted(set(a) & set(b)):
            x, y = a[k], b[k]
            for name, va, vb in (("state", x.state, y.state),
                                 ("resource", x.resource_arn, y.resource_arn),
                                 ("created", x.created_at, y.created_at)):
                if va != vb:
                    diffs.append(Difference(k, f"Field differs: {name}",
                                            f"AWS Backup {va}; job history {vb}"))
        return self._result(
            0, "Backup job history",
            f"AWS Backup ListBackupJobs, jobs created from {since:%Y-%m-%d} ({api.evidence_id})",
            f"Client job history, same window ({rep.evidence_id})", len(a), len(b), diffs,
            [api.evidence_id, rep.evidence_id], CheckType.ACCURACY)

    def _ipe_schedule(self, pops: OP01Populations) -> IPECheckResult:
        diffs = list(pops.schedule_issues)
        for r in sorted(pops.runs.values(), key=lambda r: r.key):
            if r.scheduled and not r.jobs:
                rule = f"{r.rule.plan_name}/{r.rule.rule_name}" if r.rule else ""
                diffs.append(Difference(r.key, "Run due, no job in the history",
                                        f"due {_fmt(r.due)} under {rule}",
                                        "No backup job started: added to the population as a "
                                        "missed run."))
            elif not r.scheduled:
                j = r.jobs[0]
                diffs.append(Difference(
                    j.job_id, "Job not matched to a due run",
                    f"{resource_name(j.resource_arn)} {j.state} created {_fmt(j.created_at)}",
                    "On-demand backup: added to the population." if j.plan_id is None else ""))
        refs = [pops.rules.evidence.evidence_id, pops.selections.evidence.evidence_id,
                pops.report.evidence.evidence_id]
        return self._result(
            1, "Backup runs in the period",
            f"Runs due under the backup plans ({pops.rules.evidence.evidence_id}, "
            f"{pops.selections.evidence.evidence_id})",
            f"Jobs in the history created in the period ({pops.report.evidence.evidence_id})",
            len(pops.expected), len(pops.period_jobs), diffs, refs, CheckType.COMPLETENESS)

    def _ipe_changes(self, pops: OP01Populations) -> IPECheckResult:
        log = pops.changes.value
        diffs: list[Difference] = []
        if not log.covers_query:
            diffs.append(Difference("CloudTrail coverage", "History does not cover the period",
                                    f"history from {log.coverage_start:%Y-%m-%d}"))
        created = [d for d in [*(r.plan_created_at for r in pops.rules.value),
                               *(s.created_at for s in pops.selections.value)] if d]
        changes = [e for e in log.events if e.event_name in CHANGE_EVENTS and not e.read_only]
        for e in changes:
            known = e.event_name.startswith("Create") and any(
                abs(e.event_time - c) <= timedelta(minutes=5) for c in created)
            diffs.append(Difference(
                f"{e.event_name} {_fmt(e.event_time)}", "Backup configuration changed",
                f"by {e.actor}",
                "Creation already reflected: runs are expected from this date." if known else ""))
        ev = pops.changes.evidence.evidence_id
        return self._result(
            2, "Backup plans over the period",
            f"Plan and assignment creation dates at extraction "
            f"({pops.rules.evidence.evidence_id}, {pops.selections.evidence.evidence_id})",
            f"CloudTrail plan and assignment changes in the period ({ev})", len(created),
            len(changes), diffs,
            [pops.rules.evidence.evidence_id, pops.selections.evidence.evidence_id, ev],
            CheckType.COMPLETENESS)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: OP01Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=r.key, label=f"{resource_name(r.resource_arn)} {_fmt(r.due)}",
                           fields={"Resource": resource_name(r.resource_arn), "Run": r.kind,
                                   "Due (UTC)": r.due, "Status": r.status})
                for r in pops.runs.values()]

    def population_tables(self, pops: OP01Populations, ctx: RunContext) -> list[Table]:
        refs = [pops.report.evidence.evidence_id, pops.rules.evidence.evidence_id,
                pops.selections.evidence.evidence_id]
        summary: dict[tuple[str, str, str], list[int]] = {}
        for r in pops.runs.values():
            plan = f"{r.rule.plan_name}/{r.rule.rule_name}" if r.rule else r.kind
            row = summary.setdefault((resource_name(r.resource_arn), plan, r.kind), [0, 0, 0, 0])
            row[0] += 1
            row[1 if r.succeeded else 2 if r.jobs else 3] += 1
        exceptions = []
        for r in sorted(pops.runs.values(), key=lambda r: r.due):
            if r.succeeded:
                continue
            inc = pops.incident_for(r)
            f = r.final
            exceptions.append([resource_name(r.resource_arn), r.kind, r.due, r.status,
                               f.job_id if f else "(none)", f.status_message if f else "",
                               inc.incident_id if inc else "(none)",
                               inc.resolved_at if inc else None, pops.recovered_at(r)])
        rules = [[r.plan_name, r.rule_name, r.schedule or "(none)", r.timezone,
                  r.start_window_minutes, r.vault] for r in pops.rules.value]
        sels = [[s.name, s.plan_id, s.created_at,
                 ", ".join(resource_name(x) for x in s.resources) or "(none)",
                 "Yes" if s.conditional else "No"] for s in pops.selections.value]
        return [
            Table(title="Backup runs in the period by resource",
                  columns=["Resource", "Plan / rule", "Run", "Runs", "Completed",
                           "Failed or unfinished", "Missed (no job)"],
                  rows=[[*k, *v] for k, v in sorted(summary.items())], evidence_ids=refs),
            Table(title="Runs that did not complete (all, sampled or not)",
                  columns=["Resource", "Run", "Due (UTC)", "Status", "Final job", "Message",
                           "Incident", "Incident resolved (UTC)", "Next successful backup (UTC)"],
                  rows=exceptions,
                  evidence_ids=[*refs, pops.incidents.evidence.evidence_id],
                  note="Listed for completeness. The sample is the test of record; see the "
                       "Exceptions tab."),
            Table(title="Backup plan rules", columns=["Plan", "Rule", "Schedule", "Timezone",
                                                      "Start window (min)", "Vault"],
                  rows=rules, evidence_ids=[pops.rules.evidence.evidence_id]),
            Table(title="Resource assignments", columns=["Selection", "Plan ID", "Created (UTC)",
                                                         "Resources", "Tag or condition based"],
                  rows=sels, evidence_ids=[pops.selections.evidence.evidence_id]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: OP01Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        run = pops.runs[occurrence.key]
        inc = None if run.succeeded else pops.incident_for(run)
        refs = (pops.report.evidence.evidence_id,)
        irefs = (*refs, pops.incidents.evidence.evidence_id)
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._identified(run, inc, refs, irefs))
        if "B" in attributes:
            out.append(self._resolved(run, inc, pops, ctx.calendar, irefs))
        return out

    def _what(self, run: BackupRun) -> str:
        f = run.final
        if f is None:
            return f"No backup job started for the run due {_fmt(run.due)}"
        msg = f" ({f.status_message})" if f.status_message else ""
        return f"Job {f.job_id} ended {f.state}{msg} on {_fmt(run.failed_at)}"

    def _identified(self, run: BackupRun, inc: Incident | None, refs: tuple[str, ...],
                    irefs: tuple[str, ...]) -> AttributeResult:
        if run.succeeded:
            f = run.final
            assert f is not None
            retried = len(run.jobs) - 1
            note = (f" after {retried} failed attempt(s) in the start window"
                    if retried else "")
            return AttributeResult("A", Result.PASS, f"Job {f.job_id} completed "
                                   f"{_fmt(f.completed_at or f.created_at)}{note}.",
                                   evidence_refs=refs)
        if inc is None:
            return AttributeResult("A", Result.EXCEPTION, f"{self._what(run)}; no incident "
                                   "was raised.", evidence_refs=irefs)
        return AttributeResult("A", Result.PASS, f"{self._what(run)}; identified in "
                               f"{inc.incident_id} ({inc.priority}) opened "
                               f"{_fmt(inc.opened_at)}.", evidence_refs=irefs)

    def _resolved(self, run: BackupRun, inc: Incident | None, pops: OP01Populations,
                  cal: BusinessCalendar, refs: tuple[str, ...]) -> AttributeResult:
        if run.succeeded:
            return AttributeResult("B", Result.NA, "Backup completed; no failure to resolve.",
                                   evidence_refs=refs)
        rec = pops.recovered_at(run)
        rec_text = (f"next successful backup {_fmt(rec)}" if rec
                    else "no later successful backup in the history")
        if inc is None:
            return AttributeResult("B", Result.NA, f"No incident to assess (see A); {rec_text}.",
                                   evidence_refs=refs)
        start = run.failed_at.date()
        gaps = []
        if inc.resolved_at is None:
            gaps.append(f"{inc.incident_id} is not resolved (status {inc.status})")
        else:
            n = cal.business_days_between(start, inc.resolved_at.date())
            if n > pops.sla_days:
                gaps.append(f"{inc.incident_id} resolved {_fmt(inc.resolved_at)}, {n} business "
                            "days after the failure")
        if rec is None:
            gaps.append(rec_text)
        else:
            n = cal.business_days_between(start, rec.date())
            if n > pops.sla_days:
                gaps.append(f"{rec_text}, {n} business days after the failure")
        if gaps:
            return AttributeResult("B", Result.EXCEPTION, "; ".join(gaps)[:1].upper()
                                   + "; ".join(gaps)[1:] + f" (SLA {pops.sla_days} business "
                                   "days).", evidence_refs=refs)
        assert inc.resolved_at is not None
        return AttributeResult("B", Result.PASS, f"{inc.incident_id} resolved "
                               f"{_fmt(inc.resolved_at)}; {rec_text}; within the SLA of "
                               f"{pops.sla_days} business days.", evidence_refs=refs)
