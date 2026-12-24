"""Roll-up workbook across all controls in a run, with a deficiency listing."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

from itgc.engine.models import Conclusion
from itgc.engine.runner import COUNT_LABELS, RunResult
from itgc.workpaper import styles as S
from itgc.workpaper.excel import CAUSE_TBD, COUNTS_NOTE, Sheet

# Columns the auditor completes. The tool leaves them blank: it never classifies severity.
CLASSIFICATIONS = ["Control deficiency", "Significant deficiency", "Material weakness"]
AUDITOR_COLUMNS = [
    "Deficiency classification",
    "Compensating controls identified",
    "Financial statement accounts and assertions affected",
    "Likelihood and magnitude assessment",
    "Remediation status and date",
    "Auditor conclusion and initials",
]
LISTING_COLUMNS = ["Control", "Ref", "Type", "Attribute / item", "Condition", "Cause", "Evidence",
                   "Framework references", "Management response"]
AUDITOR_BANNER = "AUDITOR TO COMPLETE"
SEVERITY_NOTE = ("Severity is auditor judgment and is not determined by this tool. The shaded "
                 "columns are left blank for the auditor to complete.")


def _header(run: RunResult) -> list[tuple[str, str]]:
    cfg = run.ctx.config
    return [
        ("Entity", cfg.engagement.entity),
        ("Audit period", f"{cfg.period.label}: {cfg.period.start} to {cfg.period.end}"),
        ("Run", f"{run.ctx.run_id} ({run.ctx.mode}); manifest SHA-256 {run.manifest_sha256}"),
    ]


def _write_listing(dl: Sheet, items: list[list[Any]]) -> None:
    """The listing table, with blank, shaded columns for the auditor's evaluation."""
    first = len(LISTING_COLUMNS) + 1
    last = len(LISTING_COLUMNS) + len(AUDITOR_COLUMNS)
    dl.row += 1
    dl.cell(first, AUDITOR_BANNER, font=S.LABEL, fill=S.SIGN_FILL, align=S.CENTER, border=True,
            track=False)
    dl.ws.merge_cells(start_row=dl.row, start_column=first, end_row=dl.row, end_column=last)
    dl.row += 1
    blank = [None] * (len(LISTING_COLUMNS) + len(AUDITOR_COLUMNS))
    dl.table([*LISTING_COLUMNS, *AUDITOR_COLUMNS],
             [[*item, *blank[len(item):]] for item in items],
             autofilter=True, empty="No exceptions or deviations.")
    if not items:
        return
    top, bottom = dl.row - len(items), dl.row - 1
    for row in range(top, bottom + 1):
        for col in range(first, last + 1):
            dl.ws.cell(row=row, column=col).fill = S.SIGN_FILL
    dropdown = DataValidation(type="list", formula1=f'"{",".join(CLASSIFICATIONS)}"',
                              allow_blank=True, showErrorMessage=True,
                              errorTitle="Deficiency classification",
                              error="Choose a classification from the list.")
    col_letter = get_column_letter(first)
    dropdown.add(f"{col_letter}{top}:{col_letter}{bottom}")
    dl.ws.add_data_validation(dropdown)


def write_rollup(run: RunResult, out_dir: Path) -> Path:
    wb = Workbook()
    wb.remove(wb.active)
    demo = run.ctx.mode == "demo"

    sh = Sheet(wb.create_sheet("Control Summary"), "ROLLUP.1", _header(run), demo,
               "ITGC Testing Roll-up")
    rows = []
    for cr in run.controls:
        rows.append([
            cr.control_id, cr.definition.title, cr.definition.domain,
            cr.definition.frequency.title(),
            len(cr.ipe_results), len(cr.ipe_exceptions),
            *[value for _, value in cr.counts.rows()],
            cr.conclusion.value,
        ])
    sh.note(COUNTS_NOTE)
    columns = ["Control", "Title", "Domain", "Frequency", "IPE checks", "IPE exceptions",
               *COUNT_LABELS, "Conclusion"]
    sh.table(columns, rows, autofilter=True)
    for row_idx in range(sh.row - len(rows), sh.row):
        c = sh.ws.cell(row=row_idx, column=len(columns))
        c.fill = S.PASS_FILL if c.value == Conclusion.EFFECTIVE.value else S.EXC_FILL
    sh.finish()

    dl = Sheet(wb.create_sheet("Deficiency Listing"), "ROLLUP.2", _header(run), demo,
               "Deficiency Listing (for evaluation)")
    dl.note(SEVERITY_NOTE)
    dl.note("Every IPE exception and attribute deviation from this run, one per row. Rows for the "
            "same item or root cause may be evaluated together as one deficiency.")

    def refs(control_id: str) -> str:
        return "; ".join(f"{m.short_name} {m.item_id}"
                         for m in run.ctx.frameworks.for_control(control_id))

    items = []
    for cr in run.controls:
        for r in cr.ipe_exceptions:
            items.append([cr.control_id, r.check_id, "IPE exception",
                          r.population,
                          "; ".join(f"{d.key} ({d.side.lower()})" for d in r.unexplained),
                          CAUSE_TBD, ", ".join(r.evidence_refs), refs(cr.control_id)])
        for d in cr.deviations:
            items.append([cr.control_id, d.deviation_id,
                          "Attribute deviation (in sample)" if d.in_sample
                          else "Attribute deviation (outside sample)",
                          f"{d.attribute_id}: {d.attribute_name}; {d.occurrence_key}"
                          + (f" / {d.sub_item}" if d.sub_item else ""),
                          d.condition, CAUSE_TBD, ", ".join(d.evidence_refs),
                          refs(cr.control_id)])
    _write_listing(dl, items)
    dl.finish()

    fw = run.ctx.frameworks
    fm = Sheet(wb.create_sheet("Framework Mappings"), "ROLLUP.3", _header(run), demo,
               "Framework Mappings")
    fm.note("Each control tested, mapped to " + " and ".join(
        f"{f.spec.framework} ({f.spec.level.lower()}s)" for f in fw.loaded) +
        ". Mappings are maintained in data files; the file hashes are in the run manifest.")
    fm.table(["Control", "Title", "Conclusion", "Framework", "Reference", "Title of reference",
              "Coverage", "Rationale"],
             [[cr.control_id, cr.definition.title, cr.conclusion.value, m.framework, m.item_id,
               m.title, m.strength, m.rationale]
              for cr in run.controls for m in fw.for_control(cr.control_id)],
             autofilter=True, empty="No framework mappings loaded.")
    fm.section("Framework sources")
    fm.table(["Framework", "Publisher", "Reference", "Mapping file", "SHA-256"],
             [[f.spec.framework, f.spec.publisher, f.spec.reference, f.source, f.sha256]
              for f in fw.loaded])
    fm.finish()

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "ITGC_Rollup.xlsx"
    wb.save(path)
    return path
