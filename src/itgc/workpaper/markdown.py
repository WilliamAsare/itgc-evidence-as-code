"""One-page Markdown summary per run."""

from __future__ import annotations

from collections import Counter
from pathlib import Path

from itgc.engine.runner import ControlResult, RunResult


def _cell(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


MAX_ITEMS = 4


def _findings_line(cr: ControlResult) -> str:
    """One line per control: IPE exceptions, deviations by attribute, items affected."""
    parts = []
    if cr.ipe_exceptions:
        ids = ", ".join(f"{r.check_id} ({len(r.unexplained)} item(s))" for r in cr.ipe_exceptions)
        parts.append(f"IPE exception(s): {ids}.")
    if cr.deviations:
        sample = [d for d in cr.deviations if d.in_sample]
        outside = len(cr.deviations) - len(sample)
        by_attr = Counter(d.attribute_id for d in cr.deviations)
        counts = ", ".join(f"{a} x{n}" for a, n in sorted(by_attr.items()))
        items = list(dict.fromkeys(_cell(d.occurrence_key) for d in cr.deviations))
        shown = ", ".join(f"`{i}`" for i in items[:MAX_ITEMS])
        more = f" and {len(items) - MAX_ITEMS} more" if len(items) > MAX_ITEMS else ""
        where = f"{len(sample)} in sample" + (f", {outside} outside" if outside else "")
        parts.append(f"{len(cr.deviations)} deviation(s) ({where}; attribute {counts}): "
                     f"{shown}{more}.")
    if not parts:
        return ""
    return f"- **{cr.control_id}** {' '.join(parts)}"


def write_markdown(run: RunResult, path: Path) -> Path:
    cfg = run.ctx.config
    lines = [
        f"# ITGC testing summary: {cfg.engagement.entity}",
        "",
    ]
    if run.ctx.mode == "demo":
        lines += ["> **Demo run.** Synthetic data for a fictional entity. Not audit evidence.", ""]
    lines += [
        f"- **Audit period:** {cfg.period.label} ({cfg.period.start} to {cfg.period.end})",
        f"- **Run:** `{run.ctx.run_id}` ({run.ctx.mode}), started "
        f"{run.ctx.started_at.strftime('%Y-%m-%d %H:%M:%S')} UTC",
        f"- **Data as of:** {run.ctx.as_of.strftime('%Y-%m-%d %H:%M:%S')} UTC"
        + (" (bundled demo snapshot)" if run.ctx.data_as_of else ""),
        f"- **Manifest SHA-256:** `{run.manifest_sha256}`",
        f"- **Sampling seed:** {cfg.sampling.seed}"
        + ("; full-population testing on" if run.ctx.options.full_population else "")
        + ("; strict IPE gating on" if run.ctx.options.strict_ipe else ""),
        f"- **Evidence files:** {len(run.ctx.store.records)} (hashes in `evidence/SHA256SUMS`)",
        "",
        "## Results",
        "",
        "| Control | Title | IPE exceptions | Items tested | Deviations (sample) | "
        "Deviations (outside sample) | Conclusion |",
        "|---|---|---:|---:|---:|---:|---|",
    ]
    for cr in run.controls:
        outside = (str(len(cr.outside_deviations)) if cr.full_population_performed
                   else "not evaluated")
        lines.append(
            f"| {cr.control_id} | {_cell(cr.definition.title)} | {len(cr.ipe_exceptions)} | "
            f"{len(cr.sample.items) if cr.sample else 0} | {len(cr.sample_deviations)} | "
            f"{outside} | **{_cell(cr.conclusion.value)}** |"
        )

    findings = [line for cr in run.controls if (line := _findings_line(cr))]
    lines += ["", "## Findings", ""]
    lines += findings or ["No IPE exceptions or deviations."]
    lines += ["", "Each control's workpaper has the full detail (Exceptions tab) and the basis for "
              "its conclusion (Summary tab)."]
    fw = run.ctx.frameworks
    if fw.loaded:
        lines.append("Framework mappings (" + ", ".join(f.spec.framework for f in fw.loaded)
                     + ") are in `ITGC_Rollup.xlsx`, Framework Mappings tab.")

    n = sum(1 for k in run.outputs if k not in ("ROLLUP", "SUMMARY"))
    lines += ["", f"Workpapers: {n} control workpaper(s) in `workpapers/`, and the roll-up "
              "with the deficiency listing in `ITGC_Rollup.xlsx`.", ""]
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return path
