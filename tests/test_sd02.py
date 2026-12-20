"""SD-02 unit tests: re-performance, attributes, IPE, migration log CSV and extracts."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from itgc.adapters.capabilities import MigrationEntity, ReleaseRecord
from itgc.adapters.csv_reports import CsvReport, MigrationLogCsv
from itgc.config import AuditPeriod, RunConfig
from itgc.controls.sd02_data_migration.control import (
    ExtractError,
    SD02DataMigration,
    SD02Populations,
    column_sum,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

PERIOD = AuditPeriod.model_validate({"start": "2026-01-01", "end": "2026-06-30",
                                     "label": "H1"})
RUN = datetime(2026, 3, 14, 20, tzinfo=UTC)
HEADER = ["id", "amount"]
SOURCE = [{"id": "1", "amount": "100.00"}, {"id": "2", "amount": "-25.50"},
          {"id": "3", "amount": "10.00"}]


def ent(entity: str = "balances", *, mid: str = "MIG-1", rel: str | None = "REL-1",
        src: tuple[int, str, str] = (3, "84.50", "6"), tgt: tuple[int, str, str] | None = None,
        rej: tuple[int, str, str] = (0, "0", ""), why: str | None = None,
        extracts: bool = True, run: datetime = RUN, rec_by: str | None = "a@x",
        rec_at: date | None = date(2026, 3, 15), sig_by: str | None = "b@x",
        sig_at: date | None = date(2026, 3, 15)) -> MigrationEntity:
    tgt = tgt or src
    return MigrationEntity(
        mid, rel, "Ledger load", entity, run, "Completed", "Old", "New", src[0], tgt[0],
        rej[0], "amount", Decimal(src[1]), Decimal(tgt[1]), Decimal(rej[1]), "id",
        Decimal(src[2]), Decimal(tgt[2]), Decimal(rej[2]) if rej[2] else None, why,
        f"{entity}_source.csv" if extracts else None,
        f"{entity}_target.csv" if extracts else None, rec_by, rec_at, sig_by, sig_at)


@dataclass
class StubLog:
    files: dict[str, list[dict[str, str]]] = field(default_factory=dict)

    def entities(self) -> Sourced[list[MigrationEntity]]:
        raise NotImplementedError

    def extract(self, relpath: str, system: str, parameters: dict[str, str]
                ) -> Sourced[list[dict[str, str]]] | None:
        rows = self.files.get(relpath)
        return None if rows is None else sourced(rows, f"X-{relpath}")


def release(rid: str = "REL-1", conversion: bool = True, ref: str | None = "MIG-1",
            go_live: date = date(2026, 3, 16)) -> ReleaseRecord:
    return ReleaseRecord(rid, "Ledger", "ledger", "2.0.0", "Major release", "Live", go_live,
                         None, None, None, None, conversion, None, None, ref)


def build(log: list[MigrationEntity] | None = None, target: list[dict[str, str]] | None = None,
          register: list[ReleaseRecord] | None = None,
          params: dict[str, str] | None = None) -> SD02Populations:
    files = {"balances_source.csv": SOURCE,
             "balances_target.csv": target if target is not None else SOURCE}
    return SD02Populations(
        log=Sourced(log if log is not None else [ent()],
                    replace(fake_evidence("E-1"), parameters=params if params is not None
                            else {"run_from": "2025-01-01", "run_to": "2026-07-31"})),
        register=sourced(register if register is not None else [release()], "E-2"),
        source=StubLog(files), period=PERIOD, tolerance=Decimal("0.00"))


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), datetime(2026, 7, 1, tzinfo=UTC))


def results(p: SD02Populations, ctx: RunContext, key: str = "MIG-1"
            ) -> list[AttributeResult]:
    ctl = SD02DataMigration()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return ctl.test(occ, p, ctx, ["A", "B", "C"])


def by_attr(rs: list[AttributeResult]) -> dict[str, AttributeResult]:
    return {r.attribute_id: r for r in rs}


def ipe(p: SD02Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in SD02DataMigration().ipe_checks(p, ctx)}


# --------------------------------------------------------------- re-performance


def test_column_sum() -> None:
    assert column_sum(SOURCE, "amount") == Decimal("84.50")
    assert column_sum([{"a": "1,250.00"}, {"a": ""}], "a") == Decimal("1250.00")
    with pytest.raises(ExtractError, match="not in the extract"):
        column_sum(SOURCE, "missing")
    with pytest.raises(ExtractError, match="line 2"):
        column_sum([{"a": "abc"}], "a")


def test_population_is_migrations_run_in_period(ctx: RunContext) -> None:
    p = build([ent(), ent("journals"), ent(mid="MIG-0", run=datetime(2025, 6, 1, tzinfo=UTC))])
    assert list(p.migrations) == ["MIG-1"] and len(p.migrations["MIG-1"]) == 2


# ------------------------------------------------------------------ attributes


def test_reconciles(ctx: RunContext) -> None:
    r = by_attr(results(build(), ctx))
    assert [r[a].result for a in "ABC"] == [Result.PASS] * 3
    assert "re-performed from the extracts" in r["A"].comment and r["A"].sub_item == "balances"
    assert "before REL-1 went live on 2026-03-16" in r["C"].comment


def test_missing_records(ctx: RunContext) -> None:
    p = build([ent(tgt=(2, "-15.50", "5"))], target=SOURCE[1:])
    r = by_attr(results(p, ctx))
    assert r["A"].result is Result.EXCEPTION and "1 record(s) not accounted for" in r["A"].comment
    assert r["B"].result is Result.EXCEPTION and "difference 100.00" in r["B"].comment


def test_rejected_records_explained(ctx: RunContext) -> None:
    log = [ent(tgt=(2, "-15.50", "5"), rej=(1, "100.00", "1"), why="duplicate of customer 9")]
    r = by_attr(results(build(log, target=SOURCE[1:]), ctx))
    assert r["A"].result is Result.PASS and "duplicate of customer 9" in r["A"].comment
    assert r["B"].result is Result.PASS


def test_rejected_records_not_explained(ctx: RunContext) -> None:
    log = [ent(tgt=(2, "-15.50", "5"), rej=(1, "100.00", "1"))]
    r = by_attr(results(build(log, target=SOURCE[1:]), ctx))
    assert r["A"].result is Result.EXCEPTION and "not explained" in r["A"].comment


def test_amount_changed(ctx: RunContext) -> None:
    changed = [SOURCE[0], {"id": "2", "amount": "-20.50"}, SOURCE[2]]
    r = by_attr(results(build([ent(tgt=(3, "89.50", "6"))], target=changed), ctx))
    assert r["A"].result is Result.PASS
    assert r["B"].result is Result.EXCEPTION and "difference -5.00" in r["B"].comment


def test_key_changed_breaks_hash_total(ctx: RunContext) -> None:
    rekeyed = [SOURCE[0], {"id": "7", "amount": "-25.50"}, SOURCE[2]]
    r = by_attr(results(build([ent(tgt=(3, "84.50", "11"))], target=rekeyed), ctx))
    assert r["B"].result is Result.EXCEPTION and "id hash total differs by -5" in r["B"].comment


def test_no_extracts_uses_log_figures(ctx: RunContext) -> None:
    r = by_attr(results(build([ent(extracts=False)]), ctx))
    assert r["A"].result is Result.PASS and "per the log (not re-performed)" in r["A"].comment


@pytest.mark.parametrize(("entity", "text"), [
    (ent(sig_by=None, sig_at=None), "Balances: not signed off"),
    (ent(rec_by=None, rec_at=None), "Balances: no reconciliation recorded"),
    (ent(sig_by="a@x"), "who performed the reconciliation"),
    (ent(sig_at=date(2026, 3, 18)), "after REL-1 went live on 2026-03-16"),
])
def test_sign_off_exceptions(ctx: RunContext, entity: MigrationEntity, text: str) -> None:
    r = by_attr(results(build([entity]), ctx))["C"]
    assert r.result is Result.EXCEPTION and text in r.comment


# ------------------------------------------------------------------------- IPE


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_log_integrity(ctx: RunContext) -> None:
    p = build([ent(), ent(), ent("other", sig_at=None)], params={})
    sides = {(x.key, x.side) for x in ipe(p, ctx)["IPE-SD02-01"].unexplained}
    assert sides == {("Log parameters", "Window not documented"),
                     ("MIG-1 balances", "Entity listed twice"),
                     ("MIG-1 other", "Sign-off incomplete")}


def test_ipe_conversion_not_logged(ctx: RunContext) -> None:
    p = build(register=[release(), release("REL-2", ref="MIG-9"), release("REL-3", ref=None),
                        release("REL-4", conversion=False, ref=None)])
    sides = [(x.key, x.side) for x in ipe(p, ctx)["IPE-SD02-02"].unexplained]
    assert sides == [("MIG-9", "Conversion not in the migration log"),
                     ("REL-3", "Conversion without a migration reference")]


def test_ipe_log_release_not_in_register(ctx: RunContext) -> None:
    c = ipe(build([ent(rel="REL-404")], register=[]), ctx)["IPE-SD02-02"]
    assert [(x.key, x.side) for x in c.unexplained] == [("MIG-1", "Release not in the register")]


def test_ipe_log_disagrees_with_extracts(ctx: RunContext) -> None:
    c = ipe(build([ent(tgt=(3, "84.50", "6"))], target=SOURCE[:2]), ctx)["IPE-SD02-03"]
    assert {x.side for x in c.unexplained} == {
        "Log target records differs from the extract",
        "Log target control total differs from the extract",
        "Log target hash total differs from the extract"}


def test_ipe_extract_missing(ctx: RunContext) -> None:
    p = build([ent("journals")])
    (d,) = ipe(p, ctx)["IPE-SD02-03"].unexplained
    assert d.side == "Not re-performed" and "journals_source.csv not provided" in d.detail


# --------------------------------------------------------------------- adapters


def write_log(folder: Path, extra: str = "") -> MigrationLogCsv:
    hdr = ("migration_id,release_id,migration_name,entity,run_at,status,source_system,"
           "target_system,source_record_count,target_record_count,rejected_record_count,"
           "total_field,source_control_total,target_control_total,rejected_control_total,"
           "hash_field,source_hash_total,target_hash_total,rejected_hash_total,"
           "rejection_explanation,source_extract,target_extract,reconciled_by_email,"
           "reconciled_at,signed_off_by_email,signed_off_at\n")
    row = ("MIG-1,,Load,balances,2026-03-14T20:00:00Z,Completed,Old,New,3,3,0,amount,84.50,"
           "84.50,0,,,,,,m/balances_source.csv,../outside.csv,a@x,2026-03-15,b@x,2026-03-15\n")
    (folder / "log.csv").write_text(hdr + row, encoding="utf-8")
    (folder / "log.csv.meta.yaml").write_text(
        "report_name: Log\nsource_system: Workbook\nparameters: {}\n", encoding="utf-8")
    (folder / "m").mkdir()
    (folder / "m" / "balances_source.csv").write_text(
        "id,amount\n" + "".join(f"{r['id']},{r['amount']}\n" for r in SOURCE), encoding="utf-8")
    (folder.parent / "outside.csv").write_text("id,amount\n", encoding="utf-8")
    store = EvidenceStore(folder.parent / "run", "demo")
    return MigrationLogCsv(CsvReport(folder / "log.csv", store, "client/log.csv"))


def test_migration_log_and_extracts(tmp_path: Path) -> None:
    (folder := tmp_path / "client").mkdir()
    log = write_log(folder)
    (e,) = log.entities().value
    assert e.release_id is None and e.hash_field is None and e.source_hash_total is None
    assert e.source_control_total == Decimal("84.50")
    got = log.extract("m/balances_source.csv", "Old", {"side": "source"})
    assert got is not None and len(got.value) == 3
    assert got.evidence.raw_path.endswith("client/m/balances_source.csv")
    assert log.extract("m/balances_source.csv", "Old", {}) is got
    assert log.extract("../outside.csv", "New", {}) is None  # never outside the client folder
    assert log.extract("m/missing.csv", "New", {}) is None


def test_capture_after_freeze_is_refused(tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path, "demo")
    store.frozen = True
    with pytest.raises(RuntimeError, match="evidence is frozen"):
        store.capture(relpath="x.csv", raw=b"", source_system="s", adapter="a", call="c",
                      parameters={}, started_at=datetime.now(UTC),
                      completed_at=datetime.now(UTC), record_count=0)
