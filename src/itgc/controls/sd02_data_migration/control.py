"""SD-02 Data migration and conversion."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, date, datetime, time
from decimal import Decimal, InvalidOperation
from functools import cached_property
from typing import TYPE_CHECKING

from itgc.adapters.capabilities import MigrationEntity, MigrationLogSource, ReleaseRecord
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.config import AuditPeriod
    from itgc.engine.context import RunContext

WENT_LIVE = {"Live", "Rolled back"}


class ExtractError(ValueError):
    pass


def column_sum(rows: list[dict[str, str]], column: str) -> Decimal:
    total = Decimal(0)
    for i, r in enumerate(rows, start=2):
        if column not in r:
            raise ExtractError(f"column {column!r} not in the extract")
        try:
            total += Decimal((r[column] or "0").replace(",", ""))
        except InvalidOperation as exc:
            raise ExtractError(f"line {i}: {column}={r[column]!r} is not a number") from exc
    return total


@dataclass(frozen=True)
class Figures:
    """Counts and totals of one side of an entity."""

    count: int
    total: Decimal
    hash_total: Decimal | None


@dataclass(frozen=True)
class Recomputed:
    source: Figures
    target: Figures
    evidence_ids: tuple[str, ...]


def money(d: Decimal | None) -> str:
    return "n/a" if d is None else f"{d:,.2f}"


@dataclass
class SD02Populations:
    log: Sourced[list[MigrationEntity]]
    register: Sourced[list[ReleaseRecord]]
    source: MigrationLogSource
    period: AuditPeriod
    tolerance: Decimal

    @cached_property
    def migrations(self) -> dict[str, list[MigrationEntity]]:
        """Migrations with a run in the period, and their entities."""
        start = datetime.combine(self.period.start, time.min, tzinfo=UTC)
        end = datetime.combine(self.period.end, time.max, tzinfo=UTC)
        ids = {e.migration_id for e in self.log.value if start <= e.run_at <= end}
        out: dict[str, list[MigrationEntity]] = {}
        for e in self.log.value:
            if e.migration_id in ids:
                out.setdefault(e.migration_id, []).append(e)
        return dict(sorted(out.items()))

    @cached_property
    def releases(self) -> dict[str, ReleaseRecord]:
        return {r.release_id: r for r in self.register.value}

    @cached_property
    def recomputed(self) -> dict[tuple[str, str], Recomputed | str]:
        """Re-performed figures per (migration, entity), or why they could not be."""
        out: dict[tuple[str, str], Recomputed | str] = {}
        for ents in self.migrations.values():
            for e in ents:
                out[(e.migration_id, e.entity)] = self._recompute(e)
        return out

    def _recompute(self, e: MigrationEntity) -> Recomputed | str:
        if not e.source_extract or not e.target_extract:
            return "extract files not named in the log"
        sides = []
        for rel, system, side in ((e.source_extract, e.source_system, "source"),
                                  (e.target_extract, e.target_system, "target")):
            got = self.source.extract(rel, system, {"migration_id": e.migration_id,
                                                    "entity": e.entity, "side": side})
            if got is None:
                return f"{side} extract {rel} not provided"
            try:
                sides.append((Figures(len(got.value), column_sum(got.value, e.total_field),
                                      column_sum(got.value, e.hash_field)
                                      if e.hash_field else None), got.evidence.evidence_id))
            except ExtractError as exc:
                return f"{side} extract {rel}: {exc}"
        (src, a), (tgt, b) = sides
        return Recomputed(src, tgt, (a, b))

    def figures(self, e: MigrationEntity) -> tuple[Figures, Figures, bool]:
        """(source, target, re-performed): re-performed figures where the extracts allow."""
        r = self.recomputed.get((e.migration_id, e.entity))
        if isinstance(r, Recomputed):
            return r.source, r.target, True
        return (Figures(e.source_record_count, e.source_control_total, e.source_hash_total),
                Figures(e.target_record_count, e.target_control_total, e.target_hash_total),
                False)

    def extract_refs(self, migration_id: str) -> tuple[str, ...]:
        return tuple(i for (m, _), r in self.recomputed.items() if m == migration_id
                     and isinstance(r, Recomputed) for i in r.evidence_ids)

    def in_period(self, d: date) -> bool:
        return self.period.start <= d <= self.period.end


@register_control
class SD02DataMigration(Control[SD02Populations]):
    requires = ("migration_log", "release_register")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> SD02Populations:
        assert sources.migration_log and sources.release_register
        pops = SD02Populations(
            log=sources.migration_log.entities(), register=sources.release_register.releases(),
            source=sources.migration_log, period=ctx.config.period,
            tolerance=ctx.config.release_management.control_total_tolerance)
        _ = pops.recomputed  # read the extracts now, so they are hashed with the evidence
        return pops

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: SD02Populations, ctx: RunContext) -> list[IPECheckResult]:
        return [self._ipe_log(pops), self._ipe_register(pops), self._ipe_recompute(pops)]

    def _result(self, i: int, population: str, a: str, b: str, na: int, nb: int,
                diffs: list[Difference], refs: list[str], ctype: CheckType) -> IPECheckResult:
        d = self.definition.ipe_checks[i]
        bad = {x.key for x in diffs if not x.explained}
        return IPECheckResult(
            check_id=d.id, population=population, check_type=ctype, description=d.description,
            source_a=a, source_b=b, count_a=na, count_b=nb, matched=min(na, nb) - len(bad),
            differences=diffs, evidence_refs=refs,
            alternative_procedures=list(d.alternative_procedures))

    def _ipe_log(self, pops: SD02Populations) -> IPECheckResult:
        ev = pops.log.evidence
        rows = pops.log.value
        diffs: list[Difference] = []
        params = ev.parameters or {}
        frm, to = params.get("run_from"), params.get("run_to")
        if frm is None or to is None:
            diffs.append(Difference("Log parameters", "Window not documented",
                                    "run_from / run_to not provided"))
        elif date.fromisoformat(str(frm)) > pops.period.start or \
                date.fromisoformat(str(to)) < pops.period.end:
            diffs.append(Difference("Log parameters", "Log does not cover the period",
                                    f"log {frm} to {to}"))
        seen: set[tuple[str, str]] = set()
        for e in rows:
            k = f"{e.migration_id} {e.entity}"
            if (e.migration_id, e.entity) in seen:
                diffs.append(Difference(k, "Entity listed twice", e.migration_name))
            seen.add((e.migration_id, e.entity))
            if min(e.source_record_count, e.target_record_count, e.rejected_record_count) < 0:
                diffs.append(Difference(k, "Negative count", "record counts must be >= 0"))
            for what, by, at in (("Reconciliation", e.reconciled_by_email, e.reconciled_at),
                                 ("Sign-off", e.signed_off_by_email, e.signed_off_at)):
                if bool(by) != bool(at):
                    diffs.append(Difference(k, f"{what} incomplete",
                                            "who without when, or when without who"))
        return self._result(0, "Migration log", f"Log rows ({ev.evidence_id})",
                            f"Log parameters and field rules ({ev.evidence_id})", len(rows),
                            len(rows), diffs, [ev.evidence_id], CheckType.INTEGRITY)

    def _ipe_register(self, pops: SD02Populations) -> IPECheckResult:
        logged = {e.migration_id for e in pops.log.value}
        conversions = [r for r in pops.register.value if r.data_conversion
                       and r.status in WENT_LIVE and pops.in_period(r.go_live_date)]
        diffs = []
        for r in conversions:
            if not r.conversion_ref:
                diffs.append(Difference(r.release_id, "Conversion without a migration reference",
                                        f"{r.system} went live {r.go_live_date}"))
            elif r.conversion_ref not in logged:
                diffs.append(Difference(r.conversion_ref, "Conversion not in the migration log",
                                        f"{r.release_id} {r.system} went live "
                                        f"{r.go_live_date}"))
        for mid, ents in pops.migrations.items():
            rel = ents[0].release_id
            if rel and rel not in pops.releases:
                diffs.append(Difference(mid, "Release not in the register",
                                        f"the log links {mid} to {rel}"))
        refs = [pops.register.evidence.evidence_id, pops.log.evidence.evidence_id]
        return self._result(
            1, "Data conversions in the period",
            f"Conversions in the release register ({pops.register.evidence.evidence_id})",
            f"Migrations in the log ({pops.log.evidence.evidence_id})", len(conversions),
            len(pops.migrations), diffs, refs, CheckType.COMPLETENESS)

    def _ipe_recompute(self, pops: SD02Populations) -> IPECheckResult:
        diffs: list[Difference] = []
        checked = 0
        refs = [pops.log.evidence.evidence_id]
        for ents in pops.migrations.values():
            for e in ents:
                k = f"{e.migration_id} {e.entity}"
                r = pops.recomputed[(e.migration_id, e.entity)]
                if isinstance(r, str):
                    diffs.append(Difference(k, "Not re-performed", r))
                    continue
                checked += 1
                refs += list(r.evidence_ids)
                for side, fig, (cnt, tot, hsh) in (
                        ("source", r.source, (e.source_record_count, e.source_control_total,
                                              e.source_hash_total)),
                        ("target", r.target, (e.target_record_count, e.target_control_total,
                                              e.target_hash_total))):
                    for name, mine, theirs in (("records", fig.count, cnt),
                                               ("control total", fig.total, tot),
                                               ("hash total", fig.hash_total, hsh)):
                        if theirs is not None and mine != theirs:
                            diffs.append(Difference(
                                k, f"Log {side} {name} differs from the extract",
                                f"log {theirs}; re-performed {mine}"))
        n = sum(len(v) for v in pops.migrations.values())
        return self._result(
            2, "Migration figures", f"Figures in the log ({pops.log.evidence.evidence_id})",
            "Figures re-performed from the extracts", n, checked, diffs, refs,
            CheckType.ACCURACY)

    # -------------------------------------------------------------- population
    def occurrences(self, pops: SD02Populations, ctx: RunContext) -> list[Occurrence]:
        out = []
        for mid, ents in pops.migrations.items():
            e = ents[0]
            out.append(Occurrence(key=mid, label=f"{mid} {e.migration_name}", fields={
                "Migration": e.migration_name, "Release": e.release_id or "(none)",
                "Target system": e.target_system, "Run (UTC)": min(x.run_at for x in ents),
                "Entities": len(ents), "Status": e.status}))
        return out

    def population_tables(self, pops: SD02Populations, ctx: RunContext) -> list[Table]:
        rows = []
        for ents in pops.migrations.values():
            for e in ents:
                src, tgt, redone = pops.figures(e)
                rows.append([e.migration_id, e.entity, src.count, tgt.count,
                             e.rejected_record_count, src.total, tgt.total,
                             e.rejected_control_total, src.hash_total, tgt.hash_total,
                             "Yes" if redone else "No (log figures)"])
        return [Table(
            title="Migration reconciliations (figures re-performed from the extracts)",
            columns=["Migration", "Entity", "Source records", "Target records", "Rejected",
                     "Source total", "Target total", "Rejected total", "Source hash total",
                     "Target hash total", "Re-performed"],
            rows=rows, evidence_ids=[pops.log.evidence.evidence_id])]

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: SD02Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        ents = pops.migrations[occurrence.key]
        refs = (pops.log.evidence.evidence_id, *pops.extract_refs(occurrence.key))
        out: list[AttributeResult] = []
        for e in ents:
            src, tgt, redone = pops.figures(e)
            how = "re-performed from the extracts" if redone else "per the log (not re-performed)"
            if "A" in attributes:
                out.append(self._counts(e, src, tgt, how, refs))
            if "B" in attributes:
                out.append(self._totals(e, src, tgt, how, pops.tolerance, refs))
        if "C" in attributes:
            out.append(self._sign_off(ents, pops, (*refs, pops.register.evidence.evidence_id)))
        return out

    @staticmethod
    def _counts(e: MigrationEntity, src: Figures, tgt: Figures, how: str,
                refs: tuple[str, ...]) -> AttributeResult:
        rej = e.rejected_record_count
        gap = src.count - tgt.count - rej
        text = f"Source {src.count:,}, target {tgt.count:,}, rejected {rej:,} ({how})"
        if gap:
            return AttributeResult("A", Result.EXCEPTION, f"{text}: {abs(gap):,} record(s) "
                                   f"{'not accounted for' if gap > 0 else 'more in the target'}"
                                   ".", sub_item=e.entity, evidence_refs=refs)
        if rej and not (e.rejection_explanation or "").strip():
            return AttributeResult("A", Result.EXCEPTION, f"{text}: rejected records not "
                                   "explained.", sub_item=e.entity, evidence_refs=refs)
        why = f"; rejected: {e.rejection_explanation}" if rej else ""
        return AttributeResult("A", Result.PASS, f"{text}: reconciled{why}.",
                               sub_item=e.entity, evidence_refs=refs)

    @staticmethod
    def _totals(e: MigrationEntity, src: Figures, tgt: Figures, how: str, tol: Decimal,
                refs: tuple[str, ...]) -> AttributeResult:
        gaps = []
        diff = src.total - tgt.total - e.rejected_control_total
        if abs(diff) > tol:
            gaps.append(f"{e.total_field} total: source {money(src.total)}, target "
                        f"{money(tgt.total)}, rejected {money(e.rejected_control_total)}; "
                        f"difference {money(diff)}")
        if src.hash_total is not None and tgt.hash_total is not None:
            hdiff = src.hash_total - tgt.hash_total - (e.rejected_hash_total or 0)
            if hdiff:
                gaps.append(f"{e.hash_field} hash total differs by {hdiff:,}")
        if gaps:
            return AttributeResult("B", Result.EXCEPTION, "; ".join(gaps) + f" ({how}).",
                                   sub_item=e.entity, evidence_refs=refs)
        hashed = f" and {e.hash_field} hash total" if src.hash_total is not None else ""
        return AttributeResult("B", Result.PASS, f"{e.total_field} total{hashed} reconciled: "
                               f"source {money(src.total)} = target {money(tgt.total)} + "
                               f"rejected {money(e.rejected_control_total)} ({how}).",
                               sub_item=e.entity, evidence_refs=refs)

    @staticmethod
    def _sign_off(ents: list[MigrationEntity], pops: SD02Populations,
                  refs: tuple[str, ...]) -> AttributeResult:
        gaps = []
        for e in ents:
            if not e.reconciled_by_email or not e.reconciled_at:
                gaps.append(f"{e.entity}: no reconciliation recorded")
            if not e.signed_off_by_email or not e.signed_off_at:
                gaps.append(f"{e.entity}: not signed off")
        signers = {(e.signed_off_by_email or "").lower() for e in ents} - {""}
        doers = {(e.reconciled_by_email or "").lower() for e in ents} - {""}
        if signers & doers:
            gaps.append(f"signed off by {', '.join(sorted(signers & doers))}, who performed the "
                        "reconciliation")
        rel = pops.releases.get(ents[0].release_id or "")
        last = max((e.signed_off_at for e in ents if e.signed_off_at), default=None)
        if rel is not None and last is not None and last > rel.go_live_date:
            gaps.append(f"signed off {last}, after {rel.release_id} went live on "
                        f"{rel.go_live_date}")
        if gaps:
            text = "; ".join(gaps)
            return AttributeResult("C", Result.EXCEPTION, text[:1].upper() + text[1:] + ".",
                                   evidence_refs=refs)
        when = f", before {rel.release_id} went live on {rel.go_live_date}" if rel else ""
        return AttributeResult("C", Result.PASS, f"Reconciled by {', '.join(sorted(doers))}; "
                               f"signed off by {', '.join(sorted(signers))} on {last}{when}.",
                               evidence_refs=refs)
