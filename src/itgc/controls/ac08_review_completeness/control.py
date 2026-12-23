"""AC-08 Periodic access recertification completeness."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    DirectoryRole,
    DirectoryUser,
    ReviewHeader,
    ReviewLine,
)
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import foot_total, reconcile_keys
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.engine.context import RunContext

RESOURCE = {"user": "AWS::IAM::User", "role": "AWS::IAM::Role"}
CREATE = {"CreateUser": "user", "CreateRole": "role"}
DELETE = {"DeleteUser": "user", "DeleteRole": "role"}


def pkey(ptype: str, name: str) -> str:
    return f"{ptype}:{name}"


@dataclass(frozen=True)
class Lifecycle:
    """When a principal existed, as far as current IAM and CloudTrail show."""

    key: str
    created: datetime | None  # None: before the CloudTrail window (deleted principals)
    deleted: datetime | None
    created_source: str
    deleted_source: str = ""

    def status_on(self, d: date) -> str:
        """'yes', 'no' or 'timing' (created or deleted on the day itself)."""
        if self.created and self.created.date() == d:
            return "timing"
        if self.deleted and self.deleted.date() == d:
            return "timing"
        if self.created and self.created.date() > d:
            return "no"
        if self.deleted and self.deleted.date() < d:
            return "no"
        return "yes"

    def describe(self) -> str:
        parts = [f"created {self.created:%Y-%m-%d %H:%M} UTC ({self.created_source})"
                 if self.created else "created before the CloudTrail window"]
        if self.deleted:
            parts.append(f"deleted {self.deleted:%Y-%m-%d %H:%M} UTC ({self.deleted_source})")
        return "; ".join(parts)


def _target(e: AuditEvent, ptype: str) -> str | None:
    names = e.iam_names(RESOURCE[ptype])
    return names[0] if names else None


@dataclass
class AC08Populations:
    users: Sourced[list[DirectoryUser]]
    roles: Sourced[list[DirectoryRole]]
    iam_changes: Sourced[AuditLog]
    headers: Sourced[list[ReviewHeader]]
    lines: Sourced[list[ReviewLine]]
    period_start: date
    period_end: date

    @cached_property
    def in_period(self) -> list[ReviewHeader]:
        return sorted((h for h in self.headers.value
                       if self.period_start <= h.quarter_end <= self.period_end),
                      key=lambda h: h.quarter_end)

    def lines_for(self, review_id: str) -> list[ReviewLine]:
        return [ln for ln in self.lines.value if ln.review_id == review_id]

    def listing(self, review_id: str) -> set[str]:
        return {pkey(ln.principal_type, ln.principal_name) for ln in self.lines_for(review_id)}

    def events(self, names: dict[str, str]) -> list[tuple[str, AuditEvent]]:
        out = []
        for e in self.iam_changes.value.events:
            ptype = names.get(e.event_name)
            name = _target(e, ptype) if ptype else None
            if ptype and name:
                out.append((pkey(ptype, name), e))
        return out

    @cached_property
    def lifecycles(self) -> dict[str, Lifecycle]:
        ev = self.iam_changes.evidence.evidence_id
        created = {k: e for k, e in self.events(CREATE)}
        deleted = {k: e for k, e in self.events(DELETE)}
        out: dict[str, Lifecycle] = {}
        for u in self.users.value:
            k = pkey("user", u.name)
            out[k] = Lifecycle(k, u.created, None, f"ListUsers {self.users.evidence.evidence_id}")
        for r in self.roles.value:
            if r.service_linked:
                continue
            k = pkey("role", r.name)
            out[k] = Lifecycle(k, r.created, None, f"ListRoles {self.roles.evidence.evidence_id}")
        for k, e in deleted.items():
            if k in out:
                continue  # recreated since; current IAM is authoritative
            c = created.get(k)
            out[k] = Lifecycle(k, c.event_time if c else None, e.event_time,
                               f"{c.event_name} {ev}" if c else "", f"{e.event_name} {ev}")
        return out

    def system_at(self, d: date) -> dict[str, str]:
        """key -> 'yes' or 'timing' for principals that existed on day d."""
        out = {}
        for k, lc in self.lifecycles.items():
            s = lc.status_on(d)
            if s != "no":
                out[k] = s
        return out

    def previous(self, h: ReviewHeader) -> ReviewHeader | None:
        earlier = [x for x in self.headers.value if x.quarter_end < h.quarter_end]
        return max(earlier, key=lambda x: x.quarter_end) if earlier else None

    @property
    def window_start(self) -> datetime:
        first = min((h.listing_extract_date for h in self.in_period), default=self.period_start)
        return datetime.combine(min(first, self.period_start), time.min, tzinfo=UTC)


@register_control
class AC08ReviewCompleteness(Control[AC08Populations]):
    requires = ("identity", "audit_log", "access_reviews")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC08Populations:
        assert sources.identity and sources.audit_log and sources.access_reviews
        period = ctx.config.period
        headers = sources.access_reviews.headers()
        first = min((h.listing_extract_date for h in headers.value
                     if period.start <= h.quarter_end <= period.end), default=period.start)
        start = datetime.combine(min(first, period.start), time.min, tzinfo=UTC)
        return AC08Populations(
            users=sources.identity.users(),
            roles=sources.identity.roles(),
            # Same window as AC-02, AC-04 and AC-06 when no extract precedes the period.
            iam_changes=sources.audit_log.identity_changes(start, ctx.as_of),
            headers=headers,
            lines=sources.access_reviews.lines(),
            period_start=period.start,
            period_end=period.end,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC08Populations, ctx: RunContext) -> list[IPECheckResult]:
        out = [self._ipe_coverage(pops), self._ipe_create_events(pops)]
        for h in pops.in_period:
            r = foot_total(
                check_id=f"IPE-AC08-03/{h.review_id}", population=f"Review listing {h.review_id}",
                description=self.definition.ipe_checks[2].description,
                source_a=f"Header stated count ({pops.headers.evidence.evidence_id})",
                reported_total=h.listing_record_count,
                source_b=f"Listing line items ({pops.lines.evidence.evidence_id})",
                detail_count=len(pops.lines_for(h.review_id)), key=h.review_id,
                evidence_refs=[pops.headers.evidence.evidence_id, pops.lines.evidence.evidence_id])
            out.append(r)
        return out

    def _ipe_coverage(self, pops: AC08Populations) -> IPECheckResult:
        log, ev = pops.iam_changes.value, pops.iam_changes.evidence.evidence_id
        diffs = []
        if not log.covers_query:
            diffs.append(Difference(
                key="CloudTrail coverage", side="Event history starts after the rebuild window",
                detail=(f"events retained from {log.coverage_start:%Y-%m-%d}; earliest extract "
                        f"date tested needs {log.query_start:%Y-%m-%d}")))
        return IPECheckResult(
            check_id="IPE-AC08-01", population="CloudTrail IAM events",
            check_type=CheckType.COMPLETENESS,
            description=self.definition.ipe_checks[0].description,
            source_a=f"Rebuild window {log.query_start:%Y-%m-%d} to {log.query_end:%Y-%m-%d}",
            source_b=f"CloudTrail event history from {log.coverage_start:%Y-%m-%d} ({ev})",
            count_a=1, count_b=1, matched=0 if diffs else 1, differences=diffs,
            evidence_refs=[ev],
            alternative_procedures=list(self.definition.ipe_checks[0].alternative_procedures))

    def _ipe_create_events(self, pops: AC08Populations) -> IPECheckResult:
        # Only principals created while CloudTrail was retaining events can have a creation
        # event. Earlier gaps in the event history are IPE-AC08-01's exception, not this one's.
        start = max(pops.window_start, pops.iam_changes.value.coverage_start)
        ev = pops.iam_changes.evidence.evidence_id
        current = {k: lc for k, lc in pops.lifecycles.items()
                   if lc.deleted is None and lc.created and lc.created >= start}
        created = dict(pops.events(CREATE))
        deleted = dict(pops.events(DELETE))

        def explain(key: str, side: str) -> str:
            if side.startswith("CreateUser") and key in deleted:
                d = deleted[key]
                return f"Since deleted: {d.event_name} {d.event_time:%Y-%m-%d %H:%M} UTC."
            return ""

        def detail(key: str, side: str) -> str:
            e = created.get(key)
            if e:
                return f"{e.event_name} {e.event_time:%Y-%m-%d %H:%M} UTC by {e.actor}"
            lc = pops.lifecycles.get(key)
            return f"IAM CreateDate {lc.created:%Y-%m-%d %H:%M} UTC" if lc and lc.created else ""

        return reconcile_keys(
            check_id="IPE-AC08-02", population="IAM principals created in the rebuild window",
            description=self.definition.ipe_checks[1].description,
            source_a=(f"Current users and roles with CreateDate on or after {start:%Y-%m-%d} "
                      "(the later of the rebuild window start and the CloudTrail history start) "
                      f"({pops.users.evidence.evidence_id}, {pops.roles.evidence.evidence_id})"),
            keys_a=sorted(current),
            source_b=f"CloudTrail CreateUser / CreateRole events ({ev})",
            keys_b=sorted(created),
            only_in_a_label="Created per IAM, no CloudTrail event",
            only_in_b_label="CreateUser/CreateRole event, principal not in current IAM",
            explain=explain, detail=detail,
            evidence_refs=[pops.users.evidence.evidence_id, pops.roles.evidence.evidence_id, ev])

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC08Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=h.review_id, label=f"{h.period_label} user access review", fields={
            "Quarter end": h.quarter_end, "Listing extracted": h.listing_extract_date,
            "Listing count": h.listing_record_count,
            "System count at extract": len(pops.system_at(h.listing_extract_date))})
            for h in pops.in_period]

    def population_tables(self, pops: AC08Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for h in pops.in_period:
            prev = pops.previous(h)
            cur = pops.listing(h.review_id)
            before = pops.listing(prev.review_id) if prev else set()
            system = pops.system_at(h.listing_extract_date)
            rows.append([h.review_id, h.listing_extract_date,
                         prev.review_id if prev else "(none)", len(before) if prev else None,
                         len(cur - before) if prev else None, len(before - cur) if prev else None,
                         len(cur), len(system), len(set(system) - cur), len(cur - set(system))])
        lifecycle = [[k.split(":")[0], k.split(":", 1)[1], lc.describe()]
                     for k, lc in sorted(pops.lifecycles.items())
                     if lc.deleted or (lc.created and lc.created >= pops.window_start)]
        ev = [pops.headers.evidence.evidence_id, pops.lines.evidence.evidence_id,
              pops.users.evidence.evidence_id, pops.roles.evidence.evidence_id,
              pops.iam_changes.evidence.evidence_id]
        return [
            Table(title="Review listings rolled forward and compared to the system at extract",
                  columns=["Review", "Extract date", "Previous review", "Previous listing",
                           "Added", "Dropped", "Listing", "System at extract",
                           "In system, not listed", "Listed, not in system"],
                  rows=rows, evidence_ids=ev,
                  note=("System at extract is rebuilt from current IAM and CloudTrail; it "
                        "includes principals created or deleted on the extract date.")),
            Table(title="Principals created or deleted in the rebuild window",
                  columns=["Type", "Principal", "Lifecycle"], rows=lifecycle,
                  evidence_ids=[pops.iam_changes.evidence.evidence_id]),
        ]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC08Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        h = next(x for x in pops.in_period if x.review_id == occurrence.key)
        d = h.listing_extract_date
        system, listing = pops.system_at(d), pops.listing(h.review_id)
        refs = (pops.lines.evidence.evidence_id, pops.users.evidence.evidence_id,
                pops.roles.evidence.evidence_id, pops.iam_changes.evidence.evidence_id)
        out: list[AttributeResult] = []
        if "A" in attributes:
            missing = sorted(k for k, s in system.items() if k not in listing and s == "yes")
            timing = sorted(k for k, s in system.items() if k not in listing and s == "timing")
            for k in missing:
                out.append(AttributeResult(
                    "A", Result.EXCEPTION,
                    f"Existed in IAM on {d} ({pops.lifecycles[k].describe()}) but is not on "
                    "the review listing: never reviewed in this campaign.",
                    sub_item=k, evidence_refs=refs))
            if not missing:
                note = (f" Not listed, created or deleted on the extract date (timing): "
                        f"{', '.join(timing)}." if timing else "")
                out.append(AttributeResult(
                    "A", Result.PASS,
                    f"All {len(system) - len(timing)} principals in IAM on {d} are on the "
                    f"listing.{note}", evidence_refs=refs))
        if "B" in attributes:
            extra = sorted(listing - set(system))
            for k in extra:
                lc = pops.lifecycles.get(k)
                why = (lc.describe() if lc else
                       "no such principal in current IAM or in CloudTrail since "
                       f"{pops.window_start:%Y-%m-%d}")
                out.append(AttributeResult(
                    "B", Result.EXCEPTION,
                    f"On the listing but did not exist in IAM on the stated extract date {d} "
                    f"({why}): the listing was not produced from the system on that date.",
                    sub_item=k, evidence_refs=refs))
            if not extra:
                out.append(AttributeResult(
                    "B", Result.PASS,
                    f"All {len(listing)} listing entries existed in IAM on {d}.",
                    evidence_refs=refs))
        return out
