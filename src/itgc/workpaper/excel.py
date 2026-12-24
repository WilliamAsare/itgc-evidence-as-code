"""Per-control Excel workpaper.

Tabs: Summary, Population, IPE Validation, Sample, Test Results, Exceptions.
Every tab carries the W/P reference, entity, period and control; every figure
traces to an evidence ID (E-nnn) whose raw file and SHA-256 are in the run
manifest.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.worksheet import Worksheet

from itgc import __version__
from itgc.engine.models import Conclusion, Deviation, ItemTest, Result
from itgc.engine.runner import ControlResult, RunResult
from itgc.ipe.models import IPEResult
from itgc.workpaper import styles as S

TABS = ["Summary", "Population", "IPE Validation", "Sample", "Test Results", "Exceptions"]
MAX_WIDTH = 60

CAUSE_TBD = "To be determined through inquiry of the control owner."
SEVERITY_NOTE = ("Severity is auditor judgment and is not determined by this tool. Complete the "
                 "classification on the Deficiency Listing in ITGC_Rollup.xlsx.")
COUNTS_NOTE = ("An item with exceptions is one tested item that failed at least one attribute. An "
               "item can fail several attributes, so attribute deviations can exceed items tested.")


# Excel refuses (reports as corrupt) a workbook with a cell longer than this.
EXCEL_MAX_CELL = 32_767
TRUNCATED_NOTE = " [Truncated at Excel's cell limit; the full record is in the cited evidence.]"


def excel_value(v: Any) -> Any:
    """openpyxl cannot store timezone-aware datetimes; workpapers state UTC explicitly."""
    if isinstance(v, datetime):
        return v.astimezone(UTC).replace(tzinfo=None) if v.tzinfo else v
    if isinstance(v, (list, tuple, set)):
        v = ", ".join(str(x) for x in v)
    elif isinstance(v, dict):
        v = "; ".join(f"{k}={x}" for k, x in v.items())
    if isinstance(v, str) and len(v) > EXCEL_MAX_CELL:
        return v[:EXCEL_MAX_CELL - len(TRUNCATED_NOTE)] + TRUNCATED_NOTE
    return v


# Text starting with one of these can be read as a formula by Excel or another spreadsheet.
FORMULA_TRIGGERS = ("=", "+", "-", "@", "\t", "\r")


def is_formula_like(v: Any) -> bool:
    """True for text a spreadsheet could evaluate (CWE-1236, formula injection)."""
    return isinstance(v, str) and v.startswith(FORMULA_TRIGGERS)


def tick(r: Result | None) -> str:
    if r is Result.PASS:
        return S.TICK_PASS
    if r is Result.EXCEPTION:
        return S.TICK_EXC
    if r is Result.NA:
        return S.TICK_NA
    return "Not tested"


class Sheet:
    """Writes top-to-bottom with a row cursor."""

    def __init__(self, ws: Worksheet, ref: str, header: list[tuple[str, str]], demo: bool,
                 title: str) -> None:
        self.ws = ws
        self.row = 1
        self.widths: dict[int, int] = {}
        ws.sheet_view.showGridLines = False
        ws.page_setup.orientation = "landscape"
        ws.page_setup.fitToWidth = 1
        ws.page_setup.fitToHeight = 0
        ws.sheet_properties.pageSetUpPr.fitToPage = True
        ws.print_options.horizontalCentered = True
        ws.oddFooter.left.text = f"W/P {ref}"
        ws.oddFooter.right.text = "Page &P of &N"
        if demo:
            self.cell(1, "DEMO RUN: SYNTHETIC DATA FOR A FICTIONAL ENTITY. NOT AUDIT EVIDENCE.",
                      font=S.DEMO)
            self.row += 1
        self.cell(1, title, font=S.TITLE)
        self.cell(6, f"W/P ref: {ref}", font=S.LABEL)
        self.row += 1
        for label, value in header:
            self.kv(label, value)
        self.row += 1
        ws.freeze_panes = ws.cell(row=self.row, column=1)

    def cell(self, col: int, value: Any, *, font: Any = S.BODY, fill: Any = None,
             align: Any = S.TOP, border: bool = False, fmt: str | None = None,
             track: bool = True) -> Any:
        v = excel_value(value)
        c = self.ws.cell(row=self.row, column=col, value=v)
        if is_formula_like(v):
            # Values come from client reports, IAM, GitHub and tickets, which other people
            # write. Store them as literal text so a crafted value can never become a formula.
            c.data_type = "s"
            c.quotePrefix = True
        c.font = font
        c.alignment = align
        if fill is not None:
            c.fill = fill
        if border:
            c.border = S.BOX
        if fmt:
            c.number_format = fmt
        elif isinstance(v, datetime):
            c.number_format = S.DATETIME_FMT
        elif isinstance(v, date):
            c.number_format = S.DATE_FMT
        if track and v is not None:
            longest = max((len(s) for s in str(v).splitlines()), default=0)
            if isinstance(v, (datetime, date)):
                longest = 19
            self.widths[col] = max(self.widths.get(col, 8), min(longest + 2, MAX_WIDTH))
        return c

    def kv(self, label: str, value: Any, *, value_font: Any = S.BODY, span: int = 8) -> None:
        self.cell(1, label, font=S.LABEL, fill=S.LABEL_FILL, border=True, track=False)
        self.widths[1] = max(self.widths.get(1, 8), min(len(label) + 2, 34))
        c = self.cell(2, value, font=value_font, align=S.WRAP, border=True, track=False)
        if span > 1:
            self.ws.merge_cells(start_row=self.row, start_column=2, end_row=self.row,
                                end_column=1 + span)
        text = str(excel_value(value) or "")
        lines = max(1, sum(len(p) // 110 + 1 for p in text.splitlines()) if text else 1)
        if lines > 1:
            self.ws.row_dimensions[self.row].height = min(15 * lines, 300)
        _ = c
        self.row += 1

    def section(self, text: str) -> None:
        self.row += 1
        self.cell(1, text, font=S.SECTION, track=False)
        self.row += 1

    def note(self, text: str) -> None:
        self.cell(1, text, font=S.NOTE, track=False)
        self.row += 1

    def table(self, columns: Sequence[str], rows: Iterable[Sequence[Any]], *,
              result_cols: Iterable[int] = (), autofilter: bool = False,
              empty: str = "None.") -> None:
        header_row = self.row
        for i, col in enumerate(columns, start=1):
            self.cell(i, col, font=S.HEADER, fill=S.HEADER_FILL, align=S.CENTER, border=True)
        self.row += 1
        rcols = set(result_cols)
        n = 0
        for r in rows:
            n += 1
            for i, v in enumerate(r, start=1):
                fill = None
                if i in rcols:
                    fill = {S.TICK_PASS: S.PASS_FILL, "Pass": S.PASS_FILL,
                            S.TICK_EXC: S.EXC_FILL, "IPE Exception": S.EXC_FILL,
                            "Exception": S.EXC_FILL, S.TICK_NA: S.NA_FILL}.get(str(v))
                align = S.CENTER if i in rcols else S.WRAP
                self.cell(i, v, fill=fill, align=align, border=True)
            self.row += 1
        if n == 0:
            self.cell(1, empty, font=S.NOTE, border=True, track=False)
            self.row += 1
        elif autofilter:
            last = get_column_letter(len(columns))
            self.ws.auto_filter.ref = f"A{header_row}:{last}{self.row - 1}"

    def finish(self) -> None:
        for col, w in self.widths.items():
            self.ws.column_dimensions[get_column_letter(col)].width = max(w, 10)


# ---------------------------------------------------------------------------


def _header(cr: ControlResult, run: RunResult) -> list[tuple[str, str]]:
    cfg = run.ctx.config
    p = cfg.period
    return [
        ("Entity", cfg.engagement.entity),
        ("Audit period", f"{p.label}: {p.start.isoformat()} to {p.end.isoformat()}"),
        ("Control", f"{cr.control_id} {cr.definition.title}"),
    ]


def _deviation_rows(devs: list[Deviation]) -> list[list[Any]]:
    return [[d.deviation_id, f"{d.attribute_id}: {d.attribute_name}", d.occurrence_key,
             d.sub_item or "-", d.condition, d.criteria, CAUSE_TBD, d.effect,
             ", ".join(d.evidence_refs), ""] for d in devs]


def _write_counts(sh: Sheet, cr: ControlResult) -> None:
    sh.section("Results summary")
    for label, value in cr.counts.rows():
        sh.kv(label, value)
    sh.note(COUNTS_NOTE)


def _ipe_exception_effect(cr: ControlResult) -> str:
    return (
        "The population used to test the control cannot be relied upon as complete and "
        f"accurate. Operating effectiveness of {cr.control_id} is not concluded until the "
        "exception is resolved or the alternative procedures are performed."
    )


def write_summary(wb: Workbook, cr: ControlResult, run: RunResult) -> None:
    d = cr.definition
    ref = f"{cr.control_id}.1"
    sh = Sheet(wb.create_sheet("Summary"), ref, _header(cr, run), run.ctx.mode == "demo",
               f"{cr.control_id} {d.title}: Testing Summary")
    sh.section("Control description")
    for label, value in [
        ("Domain", d.domain), ("Control objective", d.objective), ("Risk addressed", d.risk),
        ("Frequency", d.frequency.title()), ("Nature", d.nature),
        ("Type", d.control_type), ("Key control", "Yes" if d.key_control else "No"),
        ("Control owner", d.control_owner),
    ]:
        sh.kv(label, value)

    sh.section("Framework mappings")
    maps = run.ctx.frameworks.for_control(cr.control_id)
    sh.table(["Framework", "Reference", "Title", "Coverage", "Rationale"],
             [[m.framework, m.item_id, m.title, m.strength, m.rationale] for m in maps],
             empty="Not mapped to any framework.")

    sh.section("Testing approach")
    sh.kv("Test procedures", "\n".join(f"{i}. {t}" for i, t in enumerate(d.test_procedures, 1)))
    sh.kv("Population", d.population.description)
    sh.kv("Sampling unit", d.population.sampling_unit)
    if cr.sample is not None:
        s = cr.sample
        sh.kv("Sample", (f"{len(s.items)} selected from a population of {s.population_size} "
                         f"(required size for {d.frequency} control: {s.required_size}). "
                         f"{s.method}" + (f" Seed material: {s.seed_material}." if s.seed_material
                                          else "")))
    sh.kv("Full-population testing", (
        "Performed: automated attributes evaluated for every occurrence outside the sample; "
        "results reported separately on Test Results and Exceptions."
        if cr.full_population_performed else
        "Not performed (sample is the test of record; run with --full-population to evaluate "
        "automated attributes across the full population)."))
    sh.kv("Testing status", cr.testing_status)

    sh.section("Results by attribute")
    rows = []
    for a in d.attributes:
        def count(tests: list[ItemTest], aid: str = a.id) -> tuple[int, int]:
            tested = [t for t in tests if aid in t.attributes_tested]
            exc = sum(1 for t in tested if t.summary(aid) is Result.EXCEPTION)
            return len(tested), exc
        st, se = count(cr.sample_tests)
        ot, oe = count(cr.outside_tests)
        rows.append([a.id, a.name, a.criteria, st, se,
                     ot if cr.full_population_performed else "Not performed",
                     oe if cr.full_population_performed else "-",
                     S.TICK_EXC if se or oe else (S.TICK_PASS if st else "Not tested")])
    sh.table(["Attr", "Attribute", "Criteria", "Sample items tested", "Sample items with "
              "exceptions", "Items tested outside sample", "Outside-sample items with exceptions",
              "Result"], rows, result_cols=[8])

    sh.section("IPE conclusion")
    n_exc = len(cr.ipe_exceptions)
    sh.kv("IPE checks performed", f"{len(cr.ipe_results)} ({len(cr.ipe_results) - n_exc} passed, "
                                  f"{n_exc} IPE exception(s)); see W/P {cr.control_id}.3")
    sh.kv("IPE conclusion", (
        "Population validated as complete and accurate." if not n_exc else
        "IPE EXCEPTION: population not validated (" +
        ", ".join(r.check_id for r in cr.ipe_exceptions) + ")."),
        value_font=S.CONCLUSION)

    sh.section("Conclusion")
    fill = {Conclusion.EFFECTIVE: S.PASS_FILL}.get(cr.conclusion, S.EXC_FILL)
    sh.kv("Overall conclusion", cr.conclusion.value, value_font=S.CONCLUSION)
    sh.ws.cell(row=sh.row - 1, column=2).fill = fill
    for count_label, figure in cr.counts.rows():
        sh.kv(count_label, figure)
    for n in cr.conclusion_notes:
        sh.kv("Note", n)
    if cr.conclusion is Conclusion.NOT_CONCLUDED_IPE:
        procs = []
        for r in cr.ipe_exceptions:
            procs += [f"[{r.check_id}] {p}" for p in r.alternative_procedures]
        sh.kv("Alternative procedures required", "\n".join(f"- {p}" for p in procs))

    sh.section("Run integrity")
    sh.kv("Run ID", run.ctx.run_id)
    sh.kv("Mode", run.ctx.mode)
    sh.kv("Data as of (UTC)", run.ctx.as_of.strftime("%Y-%m-%d %H:%M:%S") + (
        " (when the bundled demo data was captured)" if run.ctx.data_as_of else
        " (run start; evidence extracted during the run)"))
    sh.kv("Run manifest SHA-256", run.manifest_sha256)
    sh.kv("Tool", f"itgc-evidence-as-code {__version__}")
    sh.kv("Evidence relied upon", ", ".join(e.evidence_id for e in cr.evidence))

    sh.section("Sign-off")
    sh.table(["Role", "Name", "Date"], [
        ["Prepared by", run.ctx.config.engagement.prepared_by, run.ctx.started_at.date()],
        ["Reviewed by", "", ""],
    ])
    for c in range(2, 4):
        sh.ws.cell(row=sh.row - 1, column=c).fill = S.SIGN_FILL

    sh.section("Tickmark legend")
    sh.table(["Mark", "Meaning"], S.TICKMARK_LEGEND)
    sh.finish()


def write_population(wb: Workbook, cr: ControlResult, run: RunResult) -> None:
    ref = f"{cr.control_id}.2"
    sh = Sheet(wb.create_sheet("Population"), ref, _header(cr, run), run.ctx.mode == "demo",
               f"{cr.control_id}: Population")
    ev_by_id = {e.evidence_id: e for e in cr.evidence}
    sh.section("Population sources")
    sh.table(["Evidence", "Source system", "Call / report", "Source as of (UTC)", "Records",
              "SHA-256"],
             [[e.evidence_id, e.source_system, e.call, e.source_as_of, e.record_count, e.sha256]
              for e in cr.evidence])
    if cr.definition.population.scope_exclusions:
        sh.section("Scope exclusions")
        for x in cr.definition.population.scope_exclusions:
            sh.note(f"- {x}")
    for t in cr.population_tables:
        sh.section(f"{t.title}  [{', '.join(i for i in t.evidence_ids if i in ev_by_id)}]")
        if t.note:
            sh.note(t.note)
        sh.table(t.columns, t.rows, autofilter=t is cr.population_tables[0])
    sh.finish()


def write_ipe(wb: Workbook, cr: ControlResult, run: RunResult) -> None:
    ref = f"{cr.control_id}.3"
    sh = Sheet(wb.create_sheet("IPE Validation"), ref, _header(cr, run), run.ctx.mode == "demo",
               f"{cr.control_id}: IPE Validation (completeness and accuracy)")
    sh.note("Raw output is saved before parsing and hashed (SHA-256). Verify with "
            "`itgc verify <run dir>` or any sha256sum tool against evidence/SHA256SUMS.")
    sh.section("Evidence register")
    sh.table(["Evidence", "Source system", "Exact call / report", "Parameters",
              "Extracted (UTC)", "Source as of (UTC)", "Executed as / provided by", "Records",
              "Raw file", "SHA-256", "Notes"],
             [[e.evidence_id, e.source_system, e.call, e.parameters or "-", e.completed_at,
               e.source_as_of, " / ".join(x for x in (e.caller_identity, e.provided_by) if x)
               or "-", e.record_count, e.raw_path, e.sha256, e.notes]
              for e in cr.evidence])

    sh.section("Reconciliation checks")
    sh.table(["Check", "Type", "Population", "Description", "Source A", "Count A", "Source B",
              "Count B", "Matched", "Explained differences", "Unexplained differences",
              "Result"],
             [[r.check_id, r.check_type.value, r.population, r.description, r.source_a,
               r.count_a, r.source_b, r.count_b, r.matched, len(r.explained),
               len(r.unexplained), r.result.value] for r in cr.ipe_results],
             result_cols=[12])

    sh.section("Difference detail")
    rows = []
    for r in cr.ipe_results:
        for d in r.differences:
            rows.append([r.check_id, d.key, d.side, d.detail or "-",
                         "Explained" if d.explained else "UNEXPLAINED",
                         d.explanation or "No explanation: IPE exception"])
    sh.table(["Check", "Item", "Difference", "Detail", "Status", "Explanation / basis"], rows,
             result_cols=[5], empty="No differences.")
    for row in range(sh.row - len(rows), sh.row):
        c = sh.ws.cell(row=row, column=5)
        c.fill = S.EXC_FILL if c.value == "UNEXPLAINED" else S.PASS_FILL

    exc = [r for r in cr.ipe_results if r.result is IPEResult.EXCEPTION]
    sh.section("IPE exceptions and alternative procedures")
    sh.table(["Check", "Unexplained items", "Alternative procedures required"],
             [[r.check_id, ", ".join(d.key for d in r.unexplained),
               "\n".join(f"- {p}" for p in r.alternative_procedures)] for r in exc],
             empty="None: every population was validated.")
    sh.finish()


def write_sample(wb: Workbook, cr: ControlResult, run: RunResult) -> None:
    ref = f"{cr.control_id}.4"
    sh = Sheet(wb.create_sheet("Sample"), ref, _header(cr, run), run.ctx.mode == "demo",
               f"{cr.control_id}: Sample Selection")
    s = cr.sample
    if s is None:
        sh.note("No sample selected: " + cr.testing_status)
        sh.finish()
        return
    sh.section("Selection parameters")
    sh.kv("Population size", s.population_size)
    sh.kv("Frequency", cr.definition.frequency.title())
    sh.kv("Required sample size", s.required_size)
    sh.kv("Selected", len(s.items))
    sh.kv("Method", s.method)
    sh.kv("Seed material", s.seed_material or "n/a")
    sh.kv("Run seed (config)", run.ctx.config.sampling.seed)
    sh.kv("Selected at (UTC)", s.selected_at)
    sh.kv("Reperformance", "Re-running with the same configuration and seed reproduces this "
                           "selection exactly.")
    sh.section("Selected items")
    field_names = list(s.items[0].occurrence.fields) if s.items else []
    sh.table(["Draw order", "Item", "Description", *field_names],
             [[i.draw_order, i.occurrence.key, i.occurrence.label,
               *[i.occurrence.fields.get(f) for f in field_names]] for i in s.items])
    sh.section("Full population")
    keys = s.keys
    sh.table(["Item", "Description", "Selected"],
             [[o.key, o.label, "Yes" if o.key in keys else "No"] for o in cr.occurrences])
    sh.finish()


def _result_section(sh: Sheet, cr: ControlResult, tests: list[ItemTest], title: str) -> None:
    attrs = cr.definition.attributes
    sh.section(f"{title}: summary matrix")
    sh.table(["Item", "Description", *[f"{a.id}: {a.name}" for a in attrs]],
             [[t.occurrence.key, t.occurrence.label, *[tick(t.summary(a.id)) for a in attrs]]
              for t in tests],
             result_cols=range(3, 3 + len(attrs)))
    sh.section(f"{title}: detail")
    sh.table(["Item", "Attribute", "Sub-item", "Result", "Procedure performed and result",
              "Evidence"],
             [[t.occurrence.key, r.attribute_id, r.sub_item or "-", tick(r.result), r.comment,
               ", ".join(r.evidence_refs)] for t in tests for r in t.results],
             result_cols=[4])


def write_results(wb: Workbook, cr: ControlResult, run: RunResult) -> None:
    ref = f"{cr.control_id}.5"
    sh = Sheet(wb.create_sheet("Test Results"), ref, _header(cr, run), run.ctx.mode == "demo",
               f"{cr.control_id}: Test Results")
    _write_counts(sh, cr)
    sh.section("Attributes")
    sh.table(["Attr", "Attribute", "Criteria", "Procedure", "Automated"],
             [[a.id, a.name, a.criteria, a.procedure, "Yes" if a.automated else "No"]
              for a in cr.definition.attributes])
    if not cr.sample_tests:
        sh.section("Sample testing")
        sh.note(cr.testing_status)
    else:
        if cr.ipe_exceptions:
            sh.note("Results below are qualified: the population has unresolved IPE exception(s). "
                    "See " + f"W/P {cr.control_id}.3.")
        _result_section(sh, cr, cr.sample_tests, "Sample (test of record)")
    if cr.full_population_performed:
        _result_section(sh, cr, cr.outside_tests,
                        "Outside sample (full-population testing, automated attributes)")
    sh.finish()


def write_exceptions(wb: Workbook, cr: ControlResult, run: RunResult) -> None:
    ref = f"{cr.control_id}.6"
    sh = Sheet(wb.create_sheet("Exceptions"), ref, _header(cr, run), run.ctx.mode == "demo",
               f"{cr.control_id}: Exceptions")
    cols = ["Ref", "Attribute / check", "Item", "Sub-item", "Condition", "Criteria", "Cause",
            "Effect", "Evidence", "Management response"]
    sh.note(SEVERITY_NOTE)
    _write_counts(sh, cr)

    sh.section("1. IPE exceptions")
    sh.table(cols, [[r.check_id, f"{r.check_type.value}: {r.population}",
                     r.population, ", ".join(d.key for d in r.unexplained),
                     f"{len(r.unexplained)} unexplained difference(s): " + "; ".join(
                         f"{d.key} ({d.side.lower()})" for d in r.unexplained),
                     r.description, CAUSE_TBD, _ipe_exception_effect(cr),
                     ", ".join(r.evidence_refs), ""]
                    for r in cr.ipe_exceptions],
             empty="None.")

    sh.section("2. Attribute deviations in the sample (test of record)")
    sh.table(cols, _deviation_rows(cr.sample_deviations),
             empty="None." if cr.sample_tests else "Testing not performed.")

    sh.section("3. Attribute deviations identified outside the sample")
    sh.note("Identified through full-population testing of automated attributes. These do not "
            "change the sample of record but must be evaluated as known deviations.")
    if cr.full_population_performed:
        sh.table(cols, _deviation_rows(cr.outside_deviations), empty="None identified.")
    else:
        sh.note("Full-population testing not performed in this run (use --full-population).")
    sh.finish()


def write_control_workpaper(cr: ControlResult, run: RunResult, out_dir: Path) -> Path:
    wb = Workbook()
    wb.remove(wb.active)
    write_summary(wb, cr, run)
    write_population(wb, cr, run)
    write_ipe(wb, cr, run)
    write_sample(wb, cr, run)
    write_results(wb, cr, run)
    write_exceptions(wb, cr, run)
    wb.properties.title = f"{cr.control_id} {cr.definition.title}"
    wb.properties.creator = "itgc-evidence-as-code"
    out_dir.mkdir(parents=True, exist_ok=True)
    safe = cr.definition.title.replace(" ", "_").replace("/", "-")
    path = out_dir / f"{cr.control_id}_{safe}.xlsx"
    wb.save(path)
    return path
