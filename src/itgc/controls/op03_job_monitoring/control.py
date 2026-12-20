"""OP-03 Job and batch monitoring."""

from __future__ import annotations

from bisect import bisect_left, bisect_right
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, time, timedelta
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.aws_jobs import API_EXECUTION_HISTORY_DAYS
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    Incident,
    JobExecution,
    ScheduledRule,
    StateMachine,
)
from itgc.controls._shared.failures import (
    FailureCase,
    fmt_utc,
    identified,
    link_incident,
    resolved,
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
    from itgc.engine.context import RunContext

EARLY = timedelta(minutes=2)  # an execution may start this long before the due time
LATE = timedelta(minutes=15)  # ... or this long after it (EventBridge delivery and retries)
RERUN_DAYS = timedelta(days=7)  # a manual execution this soon after a failed run reruns it
CREATED_WITH_JOB = timedelta(minutes=30)  # a rule put this soon after its job was created
RULE_TYPE = "AWS::Events::Rule"
STATE_EVENTS = {"EnableRule", "DisableRule"}
CHANGE_EVENTS = {"PutRule", "DeleteRule", "PutTargets", "RemoveTargets", *STATE_EVENTS}
UNFINISHED = {"RUNNING"}


def machine_name(arn: str) -> str:
    """arn:aws:states:...:stateMachine:gl-nightly-batch -> gl-nightly-batch."""
    return arn.rsplit(":", 1)[-1]


def is_state_machine(arn: str) -> bool:
    return ":states:" in arn and ":stateMachine:" in arn


def run_key(job: str, due: datetime) -> str:
    return f"{job} {due.astimezone(UTC):%Y-%m-%d %H:%M}"


@dataclass
class JobRun:
    """One run of a job due under a schedule rule (or an ad hoc execution), with the
    executions started for it and any reruns after it failed."""

    key: str
    job: str  # schedule rule name, or the state machine name for ad hoc runs
    state_machine_arn: str
    rule: ScheduledRule | None
    due: datetime  # scheduled time, or the execution start for ad hoc runs
    executions: list[JobExecution] = field(default_factory=list)
    reruns: list[JobExecution] = field(default_factory=list)

    @property
    def kind(self) -> str:
        return "Scheduled" if self.rule is not None else "Ad hoc"

    @property
    def final(self) -> JobExecution | None:
        return max(self.executions, key=lambda e: e.started_at) if self.executions else None

    @property
    def status(self) -> str:
        f = self.final
        if f is None:
            return "Missed"
        if f.succeeded:
            return "Succeeded"
        if f.status in UNFINISHED:
            return "Not finished"
        return f"Failed ({f.status})"

    @property
    def succeeded(self) -> bool:
        return self.status == "Succeeded"

    @property
    def failed_at(self) -> datetime:
        f = self.final
        return (f.stopped_at or f.started_at) if f else self.due


def failure_case(run: JobRun) -> FailureCase:
    f = run.final
    if f is None:
        text = f"No execution of {machine_name(run.state_machine_arn)} started for the run " \
               f"due {fmt_utc(run.due)}"
    else:
        why = ": ".join(x for x in (f.error, f.cause) if x)
        text = f"Execution {f.name} ended {f.status}{f' ({why})' if why else ''} on " \
               f"{fmt_utc(run.failed_at)}"
    ids = {e.name for e in run.executions} | {e.execution_arn for e in run.executions}
    return FailureCase(frozenset(ids),
                       frozenset({run.job, machine_name(run.state_machine_arn)}),
                       run.due, run.failed_at, text)


def disabled_spans(rule: ScheduledRule, events: list[AuditEvent], start: datetime,
                   end: datetime) -> tuple[list[tuple[datetime, datetime]], bool]:
    """When the rule was disabled in [start, end], from EnableRule / DisableRule events and
    its current state. Returns the spans and whether the events agree to the current state."""
    evs = sorted((e for e in events if e.event_name in STATE_EVENTS and not e.read_only
                  and rule.name in e.targets(RULE_TYPE)), key=lambda e: e.event_time)
    enabled = evs[0].event_name == "DisableRule" if evs else rule.enabled
    spans: list[tuple[datetime, datetime]] = []
    off_since = None if enabled else start
    for e in evs:
        if e.event_name == "DisableRule" and enabled:
            enabled, off_since = False, e.event_time
        elif e.event_name == "EnableRule" and not enabled:
            assert off_since is not None
            spans.append((off_since, e.event_time))
            enabled, off_since = True, None
    if not enabled:
        assert off_since is not None
        spans.append((off_since, end))
    return spans, enabled == rule.enabled


@dataclass(frozen=True)
class ScheduleSegment:
    """A schedule expression in force from `start` (None: from before any recorded change)."""

    start: datetime | None
    expression: str
    event: AuditEvent | None = None  # the PutRule that set it
    prior: str | None = None  # expression replaced, when known
    created: bool = False  # the PutRule set the rule up together with its job


def schedule_history(rule: ScheduledRule, events: list[AuditEvent],
                     machines: dict[str, StateMachine]) -> list[ScheduleSegment]:
    """The rule's schedule over time, from the scheduleExpression of each PutRule recorded
    in CloudTrail. Before the first recorded change the schedule is the one that change set
    up (rule created with its job), else the current one (and the change is reported)."""
    puts = sorted((e for e in events if e.event_name == "PutRule" and not e.read_only
                   and rule.name in (e.targets(RULE_TYPE) or [str(e.request.get("name", ""))])
                   and e.request.get("scheduleExpression")), key=lambda e: e.event_time)
    if not puts:
        return [ScheduleSegment(None, rule.schedule or "")]
    created = any(m.created_at is not None
                  and timedelta(0) <= puts[0].event_time - m.created_at <= CREATED_WITH_JOB
                  for t in rule.targets if (m := machines.get(t)))
    first = str(puts[0].request["scheduleExpression"])
    out = [ScheduleSegment(None, first if created else rule.schedule or "")]
    for i, e in enumerate(puts):
        expr = str(e.request["scheduleExpression"])
        prior = (str(puts[i - 1].request["scheduleExpression"]) if i else None)
        out.append(ScheduleSegment(e.event_time, expr, e, prior, created=not i and created))
    return out


@dataclass
class OP03Populations:
    history: Sourced[list[JobExecution]]
    api_executions: Sourced[list[JobExecution]]
    rules: Sourced[list[ScheduledRule]]
    machines: Sourced[list[StateMachine]]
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
    def scheduled(self) -> list[ScheduledRule]:
        return [r for r in self.rules.value if r.schedule]

    @property
    def expected(self) -> dict[str, JobRun]:
        return self._schedule[0]

    @property
    def schedule_issues(self) -> list[Difference]:
        return self._schedule[1]

    @property
    def disabled(self) -> dict[str, list[tuple[datetime, datetime]]]:
        return self._schedule[2]

    @cached_property
    def histories(self) -> dict[str, list[ScheduleSegment]]:
        machines = {m.arn: m for m in self.machines.value}
        return {r.name: schedule_history(r, self.changes.value.events, machines)
                for r in self.scheduled}

    @cached_property
    def _schedule(self) -> tuple[dict[str, JobRun], list[Difference],
                                 dict[str, list[tuple[datetime, datetime]]]]:
        """Runs due under each schedule rule for each state machine it starts, in the
        period, outside the time the rule was disabled."""
        start, end = self.window
        machines = {m.arn: m for m in self.machines.value}
        issues: list[Difference] = []
        out: dict[str, JobRun] = {}
        disabled: dict[str, list[tuple[datetime, datetime]]] = {}
        for rule in self.scheduled:
            spans, agrees = disabled_spans(rule, self.changes.value.events, start, end)
            disabled[rule.name] = spans
            if not agrees:
                issues.append(Difference(rule.name, "Rule state not explained by CloudTrail",
                                         f"rule is {rule.state} now; the enable and disable "
                                         "events in the period end in the other state"))
            history = self.histories[rule.name]
            if history[-1].expression != rule.schedule:
                issues.append(Difference(rule.name, "Schedule not explained by CloudTrail",
                                         f"schedule is {rule.schedule} now; the last change in "
                                         f"the period set {history[-1].expression}"))
            sm_targets = [t for t in rule.targets if is_state_machine(t)]
            for t in rule.targets:
                if not is_state_machine(t):
                    issues.append(Difference(
                        f"{rule.name} -> {t.rsplit(':', 1)[-1]}", "Target is not a state machine",
                        t, "Outside this test (see scope exclusions); agree with the control "
                           "owner that it does not process financial data."))
            for arn in sm_targets:
                sm = machines.get(arn)
                if sm is None:
                    issues.append(Difference(f"{rule.name} -> {machine_name(arn)}",
                                             "Target state machine not found",
                                             f"{arn} is not in ListStateMachines"))
                    continue
                since = max(start, sm.created_at) if sm.created_at else start
                try:
                    dues = []
                    for i, seg in enumerate(history):
                        until = history[i + 1].start if i + 1 < len(history) else None
                        frm = max(since, seg.start) if seg.start else since
                        if until is not None and until <= frm:
                            continue
                        dues += [d for d in cron_times(seg.expression, frm,
                                                       min(end, until) if until else end)
                                 if until is None or d < until]
                except UnsupportedSchedule as exc:
                    issues.append(Difference(rule.name, "Schedule not evaluated", str(exc)))
                    continue
                job = rule.name if len(sm_targets) == 1 else f"{rule.name}/{sm.name}"
                for due in dues:
                    if any(a <= due < b for a, b in spans):
                        continue
                    k = run_key(job, due)
                    out.setdefault(k, JobRun(k, job, arn, rule, due))
        return out, issues, disabled

    @cached_property
    def period_executions(self) -> list[JobExecution]:
        start, end = self.window
        return sorted((e for e in self.history.value if start <= e.started_at <= end),
                      key=lambda e: e.started_at)

    @cached_property
    def runs(self) -> dict[str, JobRun]:
        runs = {k: JobRun(r.key, r.job, r.state_machine_arn, r.rule, r.due)
                for k, r in self.expected.items()}
        by_machine: dict[str, list[JobRun]] = {}
        for r in sorted(runs.values(), key=lambda r: r.due):
            by_machine.setdefault(r.state_machine_arn, []).append(r)
        dues = {m: [r.due for r in rs] for m, rs in by_machine.items()}
        unmatched: list[JobExecution] = []
        for e in self.period_executions:  # executions started in a run's start window
            rs, ds = by_machine.get(e.state_machine_arn, []), dues.get(e.state_machine_arn, [])
            lo, hi = bisect_left(ds, e.started_at - LATE), bisect_right(ds, e.started_at + EARLY)
            near = rs[lo:hi]
            if near:
                min(near, key=lambda r: abs(r.due - e.started_at)).executions.append(e)
            else:
                unmatched.append(e)
        for e in unmatched:  # reruns of a recent failed run, else ad hoc runs
            rs, ds = by_machine.get(e.state_machine_arn, []), dues.get(e.state_machine_arn, [])
            lo = bisect_left(ds, e.started_at - RERUN_DAYS)
            failed = [r for r in rs[lo:bisect_right(ds, e.started_at)] if not r.succeeded]
            if failed:
                failed[-1].reruns.append(e)
                continue
            job = machine_name(e.state_machine_arn)
            k = f"{job} ad hoc {e.started_at:%Y-%m-%d %H:%M}"
            runs[k] = JobRun(k, job, e.state_machine_arn, None, e.started_at, [e])
        return runs

    def incident_for(self, run: JobRun) -> Incident | None:
        return link_incident(self.incidents.value, failure_case(run))

    def recovered_at(self, run: JobRun) -> datetime | None:
        """Completion of the next successful execution of the job after the failure."""
        done = [e.stopped_at or e.started_at for e in self.history.value
                if e.state_machine_arn == run.state_machine_arn and e.succeeded
                and e.started_at > run.due and e not in run.executions]
        return min(done) if done else None


@register_control
class OP03JobMonitoring(Control[OP03Populations]):
    requires = ("jobs", "job_history", "incidents", "audit_log")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> OP03Populations:
        assert sources.jobs and sources.job_history and sources.incidents
        assert sources.audit_log
        rules = sources.jobs.scheduled_rules()
        machines = sources.jobs.state_machines()
        start = datetime.combine(ctx.config.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(ctx.config.period.end, time.max, tzinfo=UTC)
        api = sources.jobs.recent_executions([m.arn for m in machines.value])
        return OP03Populations(
            history=sources.job_history.executions(), api_executions=api, rules=rules,
            machines=machines, changes=sources.audit_log.scheduler_changes(start, end),
            incidents=sources.incidents.incidents(), period=ctx.config.period,
            sla_days=ctx.config.sla.job_failure_resolution_business_days,
            extracted_at=api.evidence.source_as_of or api.evidence.completed_at)

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: OP03Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        return [self._ipe_history(pops), self._ipe_schedule(pops), self._ipe_changes(pops),
                incident_export_integrity("IPE-OP03-04", d.ipe_checks[3].description,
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

    def _ipe_history(self, pops: OP03Populations) -> IPECheckResult:
        hist, api = pops.history.evidence, pops.api_executions.evidence
        params = hist.parameters or {}
        diffs: list[Difference] = []
        frm, to = params.get("started_from"), params.get("started_to")
        history_end: datetime | None = None
        if frm is None or to is None:
            diffs.append(Difference("History parameters", "Window not documented",
                                    "started_from / started_to not provided"))
        else:
            f, t = date.fromisoformat(str(frm)), date.fromisoformat(str(to))
            history_end = datetime.combine(t, time.max, tzinfo=UTC)
            if f > pops.period.start or t < pops.period.end:
                diffs.append(Difference("History parameters", "History does not cover the period",
                                        f"history {f} to {t}; period {pops.period.start} to "
                                        f"{pops.period.end}"))
        since = pops.extracted_at - timedelta(days=API_EXECUTION_HISTORY_DAYS)
        a = {e.execution_arn: e for e in pops.api_executions.value if e.started_at >= since}
        b = {e.execution_arn: e for e in pops.history.value if e.started_at >= since}
        for k in sorted(set(a) - set(b)):
            e = a[k]
            after = history_end is not None and e.started_at > history_end
            diffs.append(Difference(
                e.name, "In Step Functions, not in the history",
                f"{machine_name(e.state_machine_arn)} {e.status} started {fmt_utc(e.started_at)}",
                "Started after the history's last day." if after else ""))
        for k in sorted(set(b) - set(a)):
            e = b[k]
            diffs.append(Difference(e.name, "In the history, not in Step Functions",
                                    f"{machine_name(e.state_machine_arn)} {e.status} started "
                                    f"{fmt_utc(e.started_at)}"))
        for k in sorted(set(a) & set(b)):
            x, y = a[k], b[k]
            for name, va, vb in (("status", x.status, y.status),
                                 ("state machine", x.state_machine_arn, y.state_machine_arn),
                                 ("started", x.started_at, y.started_at)):
                if va != vb:
                    diffs.append(Difference(x.name, f"Field differs: {name}",
                                            f"Step Functions {va}; history {vb}"))
        return self._result(
            0, "Job execution history",
            f"Step Functions ListExecutions, executions started from {since:%Y-%m-%d} "
            f"({api.evidence_id})", f"Client execution history, same window ({hist.evidence_id})",
            len(a), len(b), diffs, [api.evidence_id, hist.evidence_id], CheckType.ACCURACY)

    def _ipe_schedule(self, pops: OP03Populations) -> IPECheckResult:
        diffs = list(pops.schedule_issues)
        for r in sorted(pops.runs.values(), key=lambda r: r.key):
            if r.rule is not None and not r.executions:
                diffs.append(Difference(r.key, "Run due, no execution in the history",
                                        f"due {fmt_utc(r.due)} under rule {r.rule.name} "
                                        f"({r.rule.schedule})",
                                        "No execution started: added to the population as a "
                                        "missed run."))
            elif r.rule is None:
                e = r.executions[0]
                diffs.append(Difference(
                    e.name, "Execution not matched to a due run",
                    f"{r.job} {e.status} started {fmt_utc(e.started_at)}",
                    "Started outside the schedule: added to the population as an ad hoc run."))
            for e in r.reruns:
                diffs.append(Difference(
                    e.name, "Execution not matched to a due run",
                    f"{r.job} {e.status} started {fmt_utc(e.started_at)}",
                    f"Rerun of {r.key} ({r.status.lower()}): considered in testing that "
                    "run."))
        refs = [pops.rules.evidence.evidence_id, pops.machines.evidence.evidence_id,
                pops.history.evidence.evidence_id]
        return self._result(
            1, "Job runs in the period",
            f"Runs due under the schedule rules ({pops.rules.evidence.evidence_id}, "
            f"{pops.machines.evidence.evidence_id})",
            f"Executions in the history started in the period "
            f"({pops.history.evidence.evidence_id})",
            len(pops.expected), len(pops.period_executions), diffs, refs,
            CheckType.COMPLETENESS)

    def _ipe_changes(self, pops: OP03Populations) -> IPECheckResult:
        log = pops.changes.value
        diffs: list[Difference] = []
        if not log.covers_query:
            diffs.append(Difference("CloudTrail coverage", "History does not cover the period",
                                    f"history from {log.coverage_start:%Y-%m-%d}"))
        machines = {m.arn: m for m in pops.machines.value}
        rules = {r.name: r for r in pops.rules.value}
        changes = [e for e in log.events if e.event_name in CHANGE_EVENTS and not e.read_only]
        for e in changes:
            names = e.targets(RULE_TYPE) or ["(rule not named)"]
            for name in names:
                diffs.append(Difference(f"{e.event_name} {name} {fmt_utc(e.event_time)}",
                                        "Schedule rule changed", f"by {e.actor}",
                                        self._explain(e, rules.get(name), machines, pops)))
        ev = pops.changes.evidence.evidence_id
        return self._result(
            2, "Schedule rules over the period",
            f"Schedule rules at extraction ({pops.rules.evidence.evidence_id})",
            f"CloudTrail rule changes in the period ({ev})", len(pops.scheduled), len(changes),
            diffs, [pops.rules.evidence.evidence_id, pops.machines.evidence.evidence_id, ev],
            CheckType.COMPLETENESS)

    @staticmethod
    def _explain(e: AuditEvent, rule: ScheduledRule | None,
                 machines: dict[str, StateMachine], pops: OP03Populations) -> str:
        if rule is None:
            return ""  # deleted or renamed: its runs before the change are not rebuilt
        if e.event_name in STATE_EVENTS:
            spans = "; ".join(f"{fmt_utc(a)} to {fmt_utc(b)}"
                              for a, b in pops.disabled.get(rule.name, []))
            return (f"Rule {e.event_name.removesuffix('Rule').lower()}d: no runs expected "
                    f"while disabled ({spans or 'none in the period'}). Authorization of the "
                    "change is tested in OP-04.")
        for t in rule.targets:
            sm = machines.get(t)
            if e.event_name in {"PutRule", "PutTargets"} and sm and sm.created_at and \
                    timedelta(0) <= e.event_time - sm.created_at <= CREATED_WITH_JOB:
                return (f"Rule set up with its job ({sm.name} created "
                        f"{fmt_utc(sm.created_at)}): runs are expected from creation.")
        if e.event_name == "PutRule":
            seg = next((x for x in pops.histories.get(rule.name, []) if x.event == e), None)
            if seg is None or seg.prior is None:
                return ""  # schedule before the change not known
            if seg.prior == seg.expression:
                return f"Schedule unchanged ({seg.expression})."
            return (f"Schedule changed from {seg.prior} to {seg.expression}: runs are expected "
                    "on the earlier schedule before the change and the new one after. "
                    "Authorization of the change is tested in OP-04.")
        if e.event_name == "PutTargets":
            arns = {str(t.get("arn", "")) for t in e.request.get("targets") or []
                    if isinstance(t, dict)}
            if arns and arns <= set(rule.targets):
                names = ", ".join(sorted(machine_name(a) for a in arns))
                return (f"Targets updated, still starting {names}: the runs are unaffected. "
                        "Authorization of the change is tested in OP-04.")
        return ""

    # -------------------------------------------------------------- population
    def occurrences(self, pops: OP03Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=r.key, label=f"{r.job} {fmt_utc(r.due)}",
                           fields={"Job": r.job,
                                   "State machine": machine_name(r.state_machine_arn),
                                   "Run": r.kind, "Due (UTC)": r.due, "Status": r.status})
                for r in pops.runs.values()]

    def population_tables(self, pops: OP03Populations, ctx: RunContext) -> list[Table]:
        refs = [pops.history.evidence.evidence_id, pops.rules.evidence.evidence_id,
                pops.machines.evidence.evidence_id]
        summary: dict[tuple[str, str, str], list[int]] = {}
        for r in pops.runs.values():
            row = summary.setdefault((r.job, machine_name(r.state_machine_arn), r.kind),
                                     [0, 0, 0, 0])
            row[0] += 1
            row[1 if r.succeeded else 2 if r.executions else 3] += 1
        exceptions = []
        for r in sorted(pops.runs.values(), key=lambda r: r.due):
            if r.succeeded:
                continue
            inc = pops.incident_for(r)
            f = r.final
            exceptions.append([r.job, r.kind, r.due, r.status, f.name if f else "(none)",
                               ": ".join(x for x in (f.error, f.cause) if x) if f else "",
                               len(r.reruns), inc.incident_id if inc else "(none)",
                               inc.resolved_at if inc else None, pops.recovered_at(r)])
        machines = {m.arn: m for m in pops.machines.value}
        rules = []
        for rule in pops.scheduled:
            spans = pops.disabled.get(rule.name, [])
            for t in rule.targets or ("(none)",):
                sm = machines.get(t)
                rules.append([rule.name, rule.schedule, rule.state, t.rsplit(":", 1)[-1],
                              sm.created_at if sm else None,
                              "; ".join(f"{fmt_utc(a)} to {fmt_utc(b)}" for a, b in spans)
                              or "(none)"])
        return [
            Table(title="Job runs in the period by job",
                  columns=["Job", "State machine", "Run", "Runs", "Succeeded",
                           "Failed or unfinished", "Missed (no execution)"],
                  rows=[[*k, *v] for k, v in sorted(summary.items())], evidence_ids=refs),
            Table(title="Runs that did not succeed (all, sampled or not)",
                  columns=["Job", "Run", "Due (UTC)", "Status", "Final execution", "Error",
                           "Reruns", "Incident", "Incident resolved (UTC)",
                           "Next successful run (UTC)"],
                  rows=exceptions,
                  evidence_ids=[*refs, pops.incidents.evidence.evidence_id],
                  note="Listed for completeness. The sample is the test of record; see the "
                       "Exceptions tab."),
            Table(title="Schedule rules", columns=["Rule", "Schedule", "State", "Target",
                                                   "Target created (UTC)",
                                                   "Disabled in the period"],
                  rows=rules, evidence_ids=[pops.rules.evidence.evidence_id,
                                            pops.machines.evidence.evidence_id,
                                            pops.changes.evidence.evidence_id]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: OP03Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        run = pops.runs[occurrence.key]
        inc = None if run.succeeded else pops.incident_for(run)
        refs = (pops.history.evidence.evidence_id,)
        irefs = (*refs, pops.incidents.evidence.evidence_id)
        out: list[AttributeResult] = []
        if "A" in attributes:
            if run.succeeded:
                f = run.final
                assert f is not None
                retried = len(run.executions) - 1
                note = f" after {retried} failed attempt(s) in the start window" if retried else ""
                out.append(AttributeResult(
                    "A", Result.PASS, f"Execution {f.name} succeeded "
                    f"{fmt_utc(f.stopped_at or f.started_at)}{note}.", evidence_refs=refs))
            else:
                out.append(identified(failure_case(run), inc, irefs))
        if "B" in attributes:
            if run.succeeded:
                out.append(AttributeResult("B", Result.NA, "Run succeeded; no failure to "
                                           "resolve.", evidence_refs=refs))
            else:
                out.append(resolved(failure_case(run), inc, pops.recovered_at(run),
                                    ctx.calendar, pops.sla_days, irefs, noun="run"))
        return out
