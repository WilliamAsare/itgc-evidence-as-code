"""AC-09 Security and audit logging."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, time, timedelta
from fnmatch import fnmatchcase
from functools import cached_property
from typing import TYPE_CHECKING, Any

from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    BucketConfig,
    EventSelection,
    Trail,
    TrailStatus,
)
from itgc.controls._shared.iam import _as_list
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod, LoggingPolicy
    from itgc.engine.context import RunContext

TRAIL_RESOURCE = "AWS::CloudTrail::Trail"
PRINCIPAL_KEYS = {"aws:principalarn", "aws:userid", "aws:principaltag", "aws:principalaccount"}


def _fmt(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


def _span(delta: timedelta) -> str:
    hours, rem = divmod(int(delta.total_seconds()) // 60, 60)
    return f"{hours}h{rem:02d}m" if hours < 48 else f"{delta.days} days"


# ------------------------------------------------------------------ evaluation


def _denies_deletion(st: dict[str, Any]) -> tuple[bool, str]:
    if st.get("Effect") != "Deny":
        return False, ""
    principal = st.get("Principal")
    everyone = principal == "*" or "*" in _as_list((principal or {}).get("AWS")
                                                    if isinstance(principal, dict) else None)
    actions = [str(a).lower() for a in _as_list(st.get("Action"))]
    if not everyone or not any(fnmatchcase("s3:deleteobject", a) for a in actions):
        return False, ""
    cond = st.get("Condition") or {}
    if not cond:
        return True, f"bucket policy statement {st.get('Sid', '(no Sid)')} denies deletion"
    keys = {k.lower().split("/")[0] for ops in cond.values() for k in ops}
    if keys <= PRINCIPAL_KEYS and all("not" in op.lower() for op in cond):
        return True, (f"bucket policy statement {st.get('Sid', '(no Sid)')} denies deletion "
                      "to all but named principals")
    return False, ""


def protection(b: BucketConfig, retention_days: int) -> tuple[bool, str]:
    if b.object_lock_enabled and b.object_lock:
        mode, days = b.object_lock.get("mode"), b.object_lock.get("days") or 0
        note = ""
        if mode == "GOVERNANCE":
            note = "; GOVERNANCE mode can be bypassed with s3:BypassGovernanceRetention"
        if days < retention_days:
            note += f"; locked for {days} days, less than the {retention_days}-day retention"
        return True, f"Object Lock {mode} with default retention of {days} days{note}"
    if b.versioning == "Enabled" and b.mfa_delete:
        return True, "versioning with MFA delete"
    for st in _as_list((b.policy or {}).get("Statement")):
        ok, why = _denies_deletion(st)
        if ok:
            return True, why
    parts = [f"versioning {b.versioning or 'never enabled'}",
             "MFA delete off" if b.versioning == "Enabled" else "",
             "Object Lock enabled without a default retention" if b.object_lock_enabled
             else "no Object Lock",
             "no bucket policy statement denies object deletion"]
    return False, "; ".join(p for p in parts if p)


def _rule_prefix(rule: dict[str, Any]) -> str | None:
    f = rule.get("Filter")
    if f is None:
        return str(rule.get("Prefix", ""))
    if "Prefix" in f:
        return str(f["Prefix"])
    if "And" in f:
        return str(f["And"].get("Prefix", ""))
    return ""  # tag or size filters: may match log files


def log_key_prefix(t: Trail) -> str:
    return f"{t.prefix.strip('/')}/AWSLogs/" if t.prefix else "AWSLogs/"


def retention(b: BucketConfig, t: Trail, retention_days: int) -> tuple[bool, str]:
    key = log_key_prefix(t)
    shortest: tuple[int, str] | None = None
    for r in b.lifecycle_rules:
        if r.get("Status") != "Enabled":
            continue
        rp = _rule_prefix(r) or ""
        if not (key.startswith(rp) or rp.startswith(key)):
            continue
        exp = r.get("Expiration") or {}
        if "Date" in exp:
            return False, f"rule {r.get('ID')} expires matching objects on {exp['Date']}"
        if "Days" in exp and (shortest is None or exp["Days"] < shortest[0]):
            shortest = (int(exp["Days"]), str(r.get("ID")))
    if shortest is None:
        return True, "no lifecycle rule expires the log files (kept indefinitely)"
    days, rid = shortest
    if days < retention_days:
        return False, (f"lifecycle rule {rid} expires log files after {days} days; policy "
                       f"requires {retention_days}")
    return True, (f"lifecycle rule {rid} expires log files after {days} days "
                  f"(policy {retention_days})")


def grants_cloudtrail_write(b: BucketConfig) -> bool:
    for st in _as_list((b.policy or {}).get("Statement")):
        p = st.get("Principal")
        svc = _as_list(p.get("Service")) if isinstance(p, dict) else []
        acts = [str(a).lower() for a in _as_list(st.get("Action"))]
        if (st.get("Effect") == "Allow" and "cloudtrail.amazonaws.com" in svc
                and any(fnmatchcase("s3:putobject", a) for a in acts)):
            return True
    return False


# ----------------------------------------------------------------- populations


@dataclass
class AC09Populations:
    trails: Sourced[list[Trail]]
    all_trails: Sourced[dict[str, str]]
    statuses: Sourced[dict[str, TrailStatus]]
    selectors: Sourced[dict[str, EventSelection]]
    buckets: dict[str, Sourced[BucketConfig]]
    changes: Sourced[AuditLog]
    period: AuditPeriod
    policy: LoggingPolicy
    extracted_at: datetime
    region: str

    @cached_property
    def by_arn(self) -> dict[str, Trail]:
        return {t.arn: t for t in self.trails.value}

    def disqualified(self, t: Trail) -> list[str]:
        why = []
        if not t.multi_region:
            why.append("single-region")
        s, sel = self.statuses.value.get(t.arn), self.selectors.value.get(t.arn)
        if not s or not s.is_logging:
            why.append("not logging")
        if not sel or not sel.management_events:
            why.append("management events not recorded")
        elif sel.read_write != "All":
            why.append(f"records {sel.read_write} management events only")
        return why

    @cached_property
    def candidates(self) -> list[Trail]:
        return [t for t in self.trails.value if not self.disqualified(t)]

    def checks(self, t: Trail) -> dict[str, tuple[bool, str]]:
        b = self.buckets[t.bucket].value
        days = self.policy.log_retention_days
        return {
            "B": (t.log_file_validation, "log file validation "
                  + ("enabled" if t.log_file_validation else "disabled")),
            "C": protection(b, days),
            "D": retention(b, t, days),
        }

    @cached_property
    def of_record(self) -> Trail | None:
        if not self.candidates:
            return None
        return max(self.candidates,
                   key=lambda t: (sum(ok for ok, _ in self.checks(t).values()), t.organization,
                                  t.name))

    def trail_events(self, t: Trail) -> list[AuditEvent]:
        return [e for e in self.changes.value.events if not e.read_only
                and any(n in (t.arn, t.name) for n in e.targets(TRAIL_RESOURCE))]

    @property
    def period_window(self) -> tuple[datetime, datetime]:
        return (datetime.combine(self.period.start, time.min, tzinfo=UTC),
                datetime.combine(self.period.end, time.max, tzinfo=UTC))

    def gaps(self, t: Trail) -> list[str]:
        start, end = self.period_window
        evs = self.trail_events(t)
        out = []
        for e in evs:
            if not start <= e.event_time <= end:
                continue
            if e.event_name == "StopLogging":
                resumed = next((x for x in evs if x.event_name == "StartLogging"
                                and x.event_time > e.event_time), None)
                if resumed:
                    out.append(f"logging stopped by {e.actor} {_fmt(e.event_time)} until "
                               f"{_fmt(resumed.event_time)} "
                               f"({_span(resumed.event_time - e.event_time)})")
                else:
                    out.append(f"logging stopped by {e.actor} {_fmt(e.event_time)} with no "
                               "StartLogging recorded")
            elif e.event_name == "DeleteTrail":
                out.append(f"trail deleted by {e.actor} {_fmt(e.event_time)}")
            elif e.event_name == "CreateTrail":
                out.append(f"trail created {_fmt(e.event_time)}, after the period began")
        return out

    @property
    def account_id(self) -> str:
        """From a trail ARN, or, when the account has no trails (the case AC-09 exists to
        catch), from the identity that ran the extraction."""
        arns = [next(iter(self.all_trails.value), ""),
                self.trails.value[0].arn if self.trails.value else "",
                self.trails.evidence.caller_identity or ""]
        for arn in arns:
            parts = arn.split(":")
            if len(parts) > 4 and parts[4]:
                return parts[4]
        return "(unknown)"


@register_control
class AC09AuditLogging(Control[AC09Populations]):
    requires = ("trails", "audit_log")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC09Populations:
        assert sources.trails and sources.audit_log
        src, cfg = sources.trails, ctx.config
        trails = src.trails()
        arns = [t.arn for t in trails.value]
        start = datetime.combine(cfg.period.start, time.min, tzinfo=UTC)
        return AC09Populations(
            trails=trails,
            all_trails=src.trail_names(),
            statuses=src.statuses(arns),
            selectors=src.selectors(arns),
            buckets={b: src.bucket(b) for b in sorted({t.bucket for t in trails.value})},
            changes=sources.audit_log.trail_changes(start, ctx.as_of),
            period=cfg.period,
            policy=cfg.audit_logging,
            extracted_at=ctx.as_of,
            region=cfg.aws.region,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC09Populations, ctx: RunContext) -> list[IPECheckResult]:
        return [self._ipe_trail_list(pops), self._ipe_delivery(pops), self._ipe_history(pops)]

    def _ipe_trail_list(self, pops: AC09Populations) -> IPECheckResult:
        regions = pops.all_trails.value

        def explain(arn: str, side: str) -> str:
            home = regions.get(arn, "")
            if side.startswith("Listed") and home and home != pops.region:
                return (f"Trail homed in {home}: not returned in {pops.region}, so it is not "
                        "multi-region (a multi-region trail appears here as a shadow trail).")
            return ""

        lt, dt = pops.all_trails.evidence.evidence_id, pops.trails.evidence.evidence_id
        return reconcile_keys(
            check_id="IPE-AC09-01", population="CloudTrail trails",
            description=self.definition.ipe_checks[0].description,
            source_a=f"cloudtrail:ListTrails, all regions ({lt})", keys_a=sorted(regions),
            source_b=f"cloudtrail:DescribeTrails incl. shadow trails ({dt})",
            keys_b=[t.arn for t in pops.trails.value],
            only_in_a_label="Listed, not described in this region",
            only_in_b_label="Described, not listed", explain=explain, evidence_refs=[lt, dt])

    def _ipe_delivery(self, pops: AC09Populations) -> IPECheckResult:
        diffs = []
        lag = timedelta(hours=pops.policy.max_delivery_lag_hours)
        for t in pops.candidates:
            s = pops.statuses.value[t.arn]
            if s.latest_delivery is None or pops.extracted_at - s.latest_delivery > lag:
                last = _fmt(s.latest_delivery) if s.latest_delivery else "never"
                diffs.append(Difference(t.name, "No recent delivery",
                                        f"latest delivery {last}; allowed lag {lag}"))
            if s.latest_delivery_error:
                diffs.append(Difference(t.name, "Delivery error", s.latest_delivery_error))
            if not grants_cloudtrail_write(pops.buckets[t.bucket].value):
                diffs.append(Difference(t.name, "Bucket policy does not allow CloudTrail writes",
                                        f"s3://{t.bucket}"))
        refs = [pops.statuses.evidence.evidence_id,
                *[pops.buckets[t.bucket].evidence.evidence_id for t in pops.candidates]]
        return IPECheckResult(
            check_id="IPE-AC09-02", population="Trails of record: delivery",
            check_type=CheckType.ACCURACY, description=self.definition.ipe_checks[1].description,
            source_a=f"cloudtrail:GetTrailStatus ({pops.statuses.evidence.evidence_id})",
            source_b="S3 log bucket policy", count_a=len(pops.candidates),
            count_b=len(pops.candidates),
            matched=len(pops.candidates) - len({d.key for d in diffs}), differences=diffs,
            evidence_refs=refs)

    def _ipe_history(self, pops: AC09Populations) -> IPECheckResult:
        log, ev = pops.changes.value, pops.changes.evidence.evidence_id
        diffs = []
        if not log.covers_query:
            diffs.append(Difference("CloudTrail coverage",
                                    "Event history does not cover the period",
                                    f"events retained from {log.coverage_start:%Y-%m-%d}; period "
                                    f"starts {log.query_start:%Y-%m-%d}"))
        for t in pops.candidates:
            s, evs = pops.statuses.value[t.arn], pops.trail_events(t)
            for name, when in (("StopLogging", s.stop_logging), ("StartLogging", s.start_logging)):
                if when is None or when < log.coverage_start:
                    continue
                match = [e for e in evs if e.event_name == name
                         and abs(e.event_time - when) <= timedelta(minutes=5)]
                if not match:
                    diffs.append(Difference(
                        t.name, f"Trail status {name}Time has no {name} event",
                        f"GetTrailStatus {name}Time {_fmt(when)}; no event within 5 minutes"))
        return IPECheckResult(
            check_id="IPE-AC09-03", population="CloudTrail configuration events",
            check_type=CheckType.COMPLETENESS,
            description=self.definition.ipe_checks[2].description,
            source_a=f"cloudtrail:GetTrailStatus ({pops.statuses.evidence.evidence_id})",
            source_b=f"LookupEvents EventSource=cloudtrail.amazonaws.com ({ev})",
            count_a=len(pops.candidates), count_b=len(log.events),
            matched=0 if diffs else max(1, len(pops.candidates)), differences=diffs,
            evidence_refs=[pops.statuses.evidence.evidence_id, ev],
            alternative_procedures=list(self.definition.ipe_checks[2].alternative_procedures))

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC09Populations, ctx: RunContext) -> list[Occurrence]:
        rec = pops.of_record
        return [Occurrence(key=f"AWS account:{pops.account_id}",
                           label=f"AWS account {pops.account_id} CloudTrail logging",
                           fields={"Trail of record": rec.name if rec else "(none)",
                                   "Trails": len(pops.all_trails.value)})]

    def population_tables(self, pops: AC09Populations, ctx: RunContext) -> list[Table]:
        rows: list[list[object]] = []
        rec = pops.of_record
        for t in pops.trails.value:
            s, sel = pops.statuses.value.get(t.arn), pops.selectors.value.get(t.arn)
            why = pops.disqualified(t)
            role = ("Trail of record" if rec and t.arn == rec.arn
                    else "Qualifies" if not why else "Not relied on: " + ", ".join(why))
            rows.append([t.name, t.home_region, "Yes" if t.multi_region else "No",
                         "Yes" if s and s.is_logging else "No",
                         (sel.read_write or "None") if sel else "?",
                         "Yes" if t.log_file_validation else "No", t.bucket,
                         s.latest_delivery if s else None, role])
        listed_only = [[arn.rsplit("/", 1)[-1], region, "Not described: single-region trail "
                        "in another region"]
                       for arn, region in sorted(pops.all_trails.value.items())
                       if arn not in pops.by_arn]
        buckets = []
        for name, b in pops.buckets.items():
            trail = next(t for t in pops.trails.value if t.bucket == name)
            prot = protection(b.value, pops.policy.log_retention_days)
            ret = retention(b.value, trail, pops.policy.log_retention_days)
            buckets.append([name, b.value.versioning or "Never enabled",
                            "Yes" if b.value.mfa_delete else "No",
                            (f"{b.value.object_lock['mode']} {b.value.object_lock['days']}d"
                             if b.value.object_lock else "None"),
                            "Yes" if prot[0] else "No", prot[1], ret[1]])
        events = [[_fmt(e.event_time), e.event_name, e.actor,
                   ", ".join(n.rsplit("/", 1)[-1] for n in e.targets(TRAIL_RESOURCE))]
                  for e in pops.changes.value.events if not e.read_only]
        ev_t = [pops.trails.evidence.evidence_id, pops.statuses.evidence.evidence_id,
                pops.selectors.evidence.evidence_id, pops.all_trails.evidence.evidence_id]
        return [
            Table(title="CloudTrail trails", columns=[
                "Trail", "Home region", "Multi-region", "Logging", "Management events",
                "Log file validation", "S3 bucket", "Latest delivery (UTC)", "Use in this test"],
                rows=rows + [[n, r, "", "", "", "", "", None, why] for n, r, why in listed_only],
                evidence_ids=ev_t),
            Table(title="Log buckets", columns=[
                "Bucket", "Versioning", "MFA delete", "Object Lock default", "Protected",
                "Protection basis", "Retention"],
                rows=buckets, evidence_ids=[b.evidence.evidence_id for b in pops.buckets.values()],
                note=f"Retention policy: {pops.policy.log_retention_days} days."),
            Table(title="CloudTrail configuration changes, period start to extraction",
                  columns=["Time", "Event", "By", "Trail"], rows=events,
                  evidence_ids=[pops.changes.evidence.evidence_id]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC09Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        rec = pops.of_record
        refs_t = (pops.trails.evidence.evidence_id, pops.statuses.evidence.evidence_id,
                  pops.selectors.evidence.evidence_id, pops.changes.evidence.evidence_id)
        out: list[AttributeResult] = []
        if rec is None:
            why = "; ".join(f"{t.name}: {', '.join(pops.disqualified(t))}"
                            for t in pops.trails.value) or "no trails"
            for a in attributes:
                if a == "A":
                    out.append(AttributeResult("A", Result.EXCEPTION, "No multi-region trail "
                                               f"records all management events ({why}).",
                                               evidence_refs=refs_t))
                else:
                    out.append(AttributeResult(a, Result.NA, "No trail of record (see A)."))
            return out
        checks = pops.checks(rec)
        bucket_ref = (pops.buckets[rec.bucket].evidence.evidence_id,)
        for a in attributes:
            if a == "A":
                gaps = pops.gaps(rec)
                if gaps:
                    out.append(AttributeResult(
                        "A", Result.EXCEPTION, f"Trail of record {rec.name}: " + "; ".join(gaps)
                        + ". Activity in that window was not delivered to the trail.",
                        evidence_refs=refs_t))
                else:
                    out.append(AttributeResult(
                        "A", Result.PASS, f"{rec.name} is multi-region, logging and records "
                        "all management events; no StopLogging, DeleteTrail or CreateTrail in "
                        "the period.", evidence_refs=refs_t))
            elif a in checks:
                ok, why = checks[a]
                refs = refs_t[:1] if a == "B" else bucket_ref
                where = rec.name if a == "B" else f"s3://{rec.bucket}"
                out.append(AttributeResult(a, Result.PASS if ok else Result.EXCEPTION,
                                           f"{where}: {why}.", evidence_refs=refs))
        return out
