"""Failure follow-up shared by the operations monitoring controls (OP-01, OP-03).

A scheduled run that failed or never started must be identified in an incident (A), and
the incident resolved, and the job run successfully again, within an SLA (B).
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING

from itgc.engine.models import AttributeResult, Result

if TYPE_CHECKING:
    from itgc.adapters.capabilities import Incident
    from itgc.engine.calendar import BusinessCalendar

LINK_DAYS = 7  # an incident naming the job or resource within this many days refers to it


def days(n: int) -> str:
    return f"{n} business day{'' if n == 1 else 's'}"


def fmt_utc(d: datetime) -> str:
    return d.astimezone(UTC).strftime("%Y-%m-%d %H:%M UTC")


@dataclass(frozen=True)
class FailureCase:
    """A run that did not succeed, described for incident matching and reporting."""

    ids: frozenset[str]  # job or execution IDs an incident may cite (any case)
    names: frozenset[str]  # resource or job names an incident may cite
    due: datetime
    failed_at: datetime
    description: str  # e.g. "Job X ended FAILED (msg) on ..."; no trailing full stop


def link_incident(incidents: Iterable[Incident], case: FailureCase,
                  link_days: int = LINK_DAYS) -> Incident | None:
    """The incident citing one of the failed job IDs; else the earliest one naming the
    resource or job, opened from an hour before the run until `link_days` after it failed."""
    ids = {i.lower() for i in case.ids}
    names = {n.lower() for n in case.names}
    items = list(incidents)
    by_id = [i for i in items if (i.related_ref or "").lower() in ids]
    if by_id:
        return min(by_id, key=lambda i: i.opened_at)
    start = case.due - timedelta(hours=1)
    near = [i for i in items if (i.related_ref or "").lower() in names
            and start <= i.opened_at <= case.failed_at + timedelta(days=link_days)]
    return min(near, key=lambda i: i.opened_at) if near else None


def identified(case: FailureCase, inc: Incident | None,
               refs: tuple[str, ...]) -> AttributeResult:
    """Attribute A for a failed or missed run."""
    if inc is None:
        return AttributeResult("A", Result.EXCEPTION, f"{case.description}; no incident was "
                               "raised.", evidence_refs=refs)
    return AttributeResult("A", Result.PASS, f"{case.description}; identified in "
                           f"{inc.incident_id} ({inc.priority or 'no priority'}) opened "
                           f"{fmt_utc(inc.opened_at)}.",
                           evidence_refs=refs)


def resolved(case: FailureCase, inc: Incident | None, recovered: datetime | None,
             cal: BusinessCalendar, sla_days: int, refs: tuple[str, ...],
             noun: str = "backup") -> AttributeResult:
    """Attribute B for a failed or missed run: incident resolved and a later successful
    run, both within `sla_days` business days of the failure."""
    rec_text = (f"next successful {noun} {fmt_utc(recovered)}" if recovered
                else f"no later successful {noun} in the history")
    if inc is None:
        return AttributeResult("B", Result.NA, f"No incident to assess (see A); {rec_text}.",
                               evidence_refs=refs)
    start = case.failed_at.date()
    gaps = []
    if inc.resolved_at is None:
        gaps.append(f"{inc.incident_id} is not resolved (status {inc.status})")
    else:
        n = cal.business_days_between(start, inc.resolved_at.date())
        if n > sla_days:
            gaps.append(f"{inc.incident_id} resolved {fmt_utc(inc.resolved_at)}, {days(n)} "
                        "after the failure")
    if recovered is None:
        gaps.append(rec_text)
    else:
        n = cal.business_days_between(start, recovered.date())
        if n > sla_days:
            gaps.append(f"{rec_text}, {days(n)} after the failure")
    if gaps:
        text = "; ".join(gaps)
        return AttributeResult("B", Result.EXCEPTION, text[:1].upper() + text[1:]
                               + f" (SLA {days(sla_days)}).", evidence_refs=refs)
    assert inc.resolved_at is not None
    return AttributeResult("B", Result.PASS, f"{inc.incident_id} resolved "
                           f"{fmt_utc(inc.resolved_at)}; {rec_text}; within the SLA of "
                           f"{days(sla_days)}.", evidence_refs=refs)
