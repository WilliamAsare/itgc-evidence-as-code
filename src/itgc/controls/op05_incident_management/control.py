"""OP-05 Incident and problem management."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import UTC, datetime, time
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import Incident
from itgc.controls._shared.failures import days, fmt_utc
from itgc.controls._shared.ipe_common import incident_export_integrity
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod, IncidentPolicy
    from itgc.engine.calendar import BusinessCalendar
    from itgc.engine.context import RunContext

RESOLVED = {"Resolved", "Closed"}
CANCELLED = "Cancelled"
_NUMBERED = re.compile(r"^(.*?)(\d+)$")


def numbering_gaps(ids: list[str]) -> list[str]:
    """IDs missing from each prefix's sequence (e.g. INC-3041 between INC-3040 and 3042)."""
    by_prefix: dict[str, tuple[set[int], int]] = {}
    for i in ids:
        m = _NUMBERED.match(i)
        if m:
            nums, width = by_prefix.get(m.group(1), (set(), len(m.group(2))))
            nums.add(int(m.group(2)))
            by_prefix[m.group(1)] = (nums, width)
    out = []
    for prefix, (nums, width) in sorted(by_prefix.items()):
        out += [f"{prefix}{n:0{width}d}" for n in range(min(nums), max(nums) + 1)
                if n not in nums]
    return out


@dataclass
class OP05Populations:
    incidents: Sourced[list[Incident]]
    period: AuditPeriod
    policy: IncidentPolicy
    extracted_at: datetime

    @cached_property
    def opened_in_period(self) -> list[Incident]:
        start = datetime.combine(self.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(self.period.end, time.max, tzinfo=UTC)
        return sorted((i for i in self.incidents.value if start <= i.opened_at <= end),
                      key=lambda i: i.opened_at)

    def scope(self, i: Incident) -> str:
        """In scope, Not financial, Unclassified (kept in scope) or Cancelled."""
        if i.status == CANCELLED:
            return "Cancelled"
        fin = {s.lower() for s in self.policy.financial_systems}
        if not fin:
            return "In scope"
        system = (i.system or "").lower()
        if system in fin:
            return "In scope"
        if system and system in {s.lower() for s in self.policy.other_systems}:
            return "Not financial"
        return "Unclassified"

    @cached_property
    def in_population(self) -> dict[str, Incident]:
        """In scope, plus unclassified systems (kept in until classified)."""
        return {i.incident_id: i for i in self.opened_in_period
                if self.scope(i) in ("In scope", "Unclassified")}

    def sla_days(self, i: Incident) -> int | None:
        return self.policy.resolution_business_days.get(i.priority or "")


@register_control
class OP05IncidentManagement(Control[OP05Populations]):
    requires = ("incidents",)

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> OP05Populations:
        assert sources.incidents
        inc = sources.incidents.incidents()
        return OP05Populations(
            incidents=inc, period=ctx.config.period, policy=ctx.config.incident_management,
            extracted_at=inc.evidence.source_as_of or inc.evidence.completed_at)

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: OP05Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition.ipe_checks
        return [incident_export_integrity(d[0].id, d[0].description, pops.incidents,
                                          pops.period.start, pops.period.end,
                                          d[0].alternative_procedures),
                self._ipe_numbering(pops), self._ipe_scope(pops)]

    def _result(self, i: int, population: str, a: str, b: str, na: int, nb: int,
                diffs: list[Difference], ctype: CheckType,
                pops: OP05Populations) -> IPECheckResult:
        d = self.definition.ipe_checks[i]
        bad = {x.key for x in diffs if not x.explained}
        return IPECheckResult(
            check_id=d.id, population=population, check_type=ctype, description=d.description,
            source_a=a, source_b=b, count_a=na, count_b=nb, matched=min(na, nb) - len(bad),
            differences=diffs, evidence_refs=[pops.incidents.evidence.evidence_id],
            alternative_procedures=list(d.alternative_procedures))

    def _ipe_numbering(self, pops: OP05Populations) -> IPECheckResult:
        ids = [i.incident_id for i in pops.incidents.value]
        gaps = numbering_gaps(ids)
        diffs = [Difference(g, "Number missing from the sequence",
                            "not in the export; deleted, or never used") for g in gaps]
        ev = pops.incidents.evidence.evidence_id
        return self._result(1, "Incident numbering", f"Numbers from the first to the last "
                            f"incident in the export ({ev})", f"Incidents in the export ({ev})",
                            len(ids) + len(gaps), len(ids), diffs, CheckType.COMPLETENESS, pops)

    def _ipe_scope(self, pops: OP05Populations) -> IPECheckResult:
        diffs = []
        for i in pops.opened_in_period:
            sc = pops.scope(i)
            if sc == "Unclassified":
                diffs.append(Difference(i.incident_id, "System not classified",
                                        f"system {i.system or '(none)'}: {i.title}"))
            elif sc == "Cancelled":
                diffs.append(Difference(
                    i.incident_id, "Cancelled", f"{i.title} ({i.system or 'no system'})",
                    "Cancelled (duplicate or false alarm): not an incident to test. "
                    "Inspected the reason on the record."))
        counts = {s: sum(1 for i in pops.opened_in_period if pops.scope(i) == s)
                  for s in ("In scope", "Not financial", "Cancelled", "Unclassified")}
        ev = pops.incidents.evidence.evidence_id
        return self._result(
            2, "Incidents opened in the period", f"Incidents opened in the period ({ev})",
            f"Classified: {counts['In scope']} in scope, {counts['Not financial']} not "
            f"financial, {counts['Cancelled']} cancelled, {counts['Unclassified']} "
            "unclassified", len(pops.opened_in_period),
            len(pops.opened_in_period) - counts["Unclassified"], diffs,
            CheckType.COMPLETENESS, pops)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: OP05Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=i.incident_id, label=f"{i.incident_id} {i.title}",
                           fields={"System": i.system or "(none)",
                                   "Priority": i.priority or "(none)", "Category": i.category,
                                   "Opened (UTC)": i.opened_at, "Status": i.status})
                for i in pops.in_population.values()]

    def population_tables(self, pops: OP05Populations, ctx: RunContext) -> list[Table]:
        ev = [pops.incidents.evidence.evidence_id]
        by_system: dict[tuple[str, str], list[int]] = {}
        for i in pops.opened_in_period:
            row = by_system.setdefault((pops.scope(i), i.system or "(none)"), [0, 0, 0, 0, 0])
            row[0] += 1
            row[{"P1": 1, "P2": 2, "P3": 3, "P4": 4}.get(i.priority or "", 0) or 0] += \
                1 if i.priority else 0
        policy = pops.policy
        sla = [[p, n, "Yes" if p in policy.root_cause_priorities else "No"]
               for p, n in sorted(policy.resolution_business_days.items())]
        return [
            Table(title="Incidents opened in the period by system",
                  columns=["Scope", "System", "Incidents", "P1", "P2", "P3", "P4"],
                  rows=[[*k, *v] for k, v in sorted(by_system.items())], evidence_ids=ev,
                  note="Only in-scope incidents (and any on unclassified systems) are in the "
                       "population."),
            Table(title="Incident policy applied",
                  columns=["Priority", "Resolution time (business days)",
                           "Root cause required"], rows=sla, evidence_ids=[]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: OP05Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        i = pops.in_population[occurrence.key]
        refs = (pops.incidents.evidence.evidence_id,)
        out: list[AttributeResult] = []
        if "A" in attributes:
            missing = [n for n, v in (("priority", i.priority), ("system", i.system),
                                      ("assignee", i.assigned_to_email)) if not v]
            out.append(AttributeResult(
                "A", Result.EXCEPTION if missing else Result.PASS,
                f"No {', '.join(missing)} recorded." if missing else
                f"{i.priority}, {i.system}, assigned to {i.assigned_to_email}.",
                evidence_refs=refs))
        if "B" in attributes:
            out.append(self._resolved(i, pops, ctx.calendar, refs))
        if "C" in attributes:
            out.append(self._root_cause(i, pops, refs))
        return out

    @staticmethod
    def _resolved(i: Incident, pops: OP05Populations, cal: BusinessCalendar,
                  refs: tuple[str, ...]) -> AttributeResult:
        sla = pops.sla_days(i)
        if sla is None:
            return AttributeResult("B", Result.NA, "No priority, so no resolution time "
                                   "applies (see A).", evidence_refs=refs)
        if i.resolved_at is None or i.status not in RESOLVED:
            n = cal.business_days_between(i.opened_at.date(), pops.extracted_at.date())
            return AttributeResult(
                "B", Result.EXCEPTION if n > sla else Result.PASS,
                f"Still {i.status.lower()} at extraction, {days(n)} after it opened "
                f"(SLA {days(sla)} for {i.priority}).", evidence_refs=refs)
        n = cal.business_days_between(i.opened_at.date(), i.resolved_at.date())
        text = (f"Opened {fmt_utc(i.opened_at)}, resolved {fmt_utc(i.resolved_at)}: {days(n)} "
                f"(SLA {days(sla)} for {i.priority}).")
        return AttributeResult("B", Result.EXCEPTION if n > sla else Result.PASS, text,
                               evidence_refs=refs)

    @staticmethod
    def _root_cause(i: Incident, pops: OP05Populations,
                    refs: tuple[str, ...]) -> AttributeResult:
        required = pops.policy.root_cause_priorities
        if i.priority not in required:
            return AttributeResult("C", Result.NA, f"{i.priority or 'No priority'}: root cause "
                                   f"required for {', '.join(required)} only.",
                                   evidence_refs=refs)
        if not (i.root_cause or "").strip():
            return AttributeResult("C", Result.EXCEPTION, f"{i.priority} incident with no "
                                   "root cause documented.", evidence_refs=refs)
        return AttributeResult("C", Result.PASS, f"Root cause: {i.root_cause}",
                               evidence_refs=refs)
