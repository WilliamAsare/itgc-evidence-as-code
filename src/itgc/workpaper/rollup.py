"""Roll-up workbook across all controls in a run, with a deficiency listing."""

from __future__ import annotations

from pathlib import Path

from openpyxl import Workbook

from itgc.engine.models import Conclusion
from itgc.engine.runner import RunResult
from itgc.workpaper import styles as S
from itgc.workpaper.excel import CAUSE_TBD, CLASSIFICATION_TBD, Sheet


def _header(run: RunResult) -> list[tuple[str, str]]:
    cfg = run.ctx.config
    return [
        ("Entity", cfg.engagement.entity),
        ("Audit period", f"{cfg.period.label}: {cfg.period.start} to {cfg.period.end}"),
        ("Run", f"{run.ctx.run_id} ({run.ctx.mode}); manifest SHA-256 {run.manifest_sha256}"),
    ]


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
            len(cr.sample.items) if cr.sample else 0,
            len(cr.sample_deviations),
            len(cr.outside_deviations) if cr.full_population_performed else "Not evaluated",
            cr.conclusion.value,
        ])
    sh.table(["Control", "Title", "Domain", "Frequency", "IPE checks", "IPE exceptions",
              "Sample size", "Sample deviations", "Outside-sample deviations", "Conclusion"],
             rows, autofilter=True)
    for row_idx in range(sh.row - len(rows), sh.row):
        c = sh.ws.cell(row=row_idx, column=10)
        c.fill = S.PASS_FILL if c.value == Conclusion.EFFECTIVE.value else S.EXC_FILL
    sh.finish()

    dl = Sheet(wb.create_sheet("Deficiency Listing"), "ROLLUP.2", _header(run), demo,
               "Deficiency Listing (for evaluation)")
    dl.note("Every IPE exception and deviation from this run. Classification and management "
            "response are completed by the engagement team.")
    items = []
    for cr in run.controls:
        for r in cr.ipe_exceptions:
            items.append([cr.control_id, r.check_id, "IPE exception",
                          r.population,
                          "; ".join(f"{d.key} ({d.side.lower()})" for d in r.unexplained),
                          CAUSE_TBD, ", ".join(r.evidence_refs), CLASSIFICATION_TBD, ""])
        for d in cr.deviations:
            items.append([cr.control_id, d.deviation_id,
                          "Deviation (sample)" if d.in_sample else "Deviation (outside sample)",
                          f"{d.attribute_id}: {d.attribute_name}; {d.occurrence_key}"
                          + (f" / {d.sub_item}" if d.sub_item else ""),
                          d.condition, CAUSE_TBD, ", ".join(d.evidence_refs),
                          CLASSIFICATION_TBD, ""])
    dl.table(["Control", "Ref", "Type", "Attribute / item", "Condition", "Cause", "Evidence",
              "Preliminary classification", "Management response"], items, autofilter=True,
             empty="No exceptions or deviations.")
    dl.finish()

    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / "ITGC_Rollup.xlsx"
    wb.save(path)
    return path
