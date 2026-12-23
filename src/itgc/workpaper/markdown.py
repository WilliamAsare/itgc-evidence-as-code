"""One-page Markdown summary per run."""

from __future__ import annotations

from pathlib import Path

from itgc.engine.runner import RunResult


def _cell(s: object) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")


SUMMARY_DETAIL_CHARS = 300


def _brief(text: str, ref: str) -> str:
    """A deviation's condition, cut at a word boundary to keep the summary to a page."""
    text = " ".join(text.split())
    if len(text) <= SUMMARY_DETAIL_CHARS:
        return text
    cut = text[:SUMMARY_DETAIL_CHARS].rsplit(" ", 1)[0].rstrip(",;:")
    return f"{cut} ... (full detail in {ref}, Exceptions tab)"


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

    for cr in run.controls:
        if not (cr.ipe_exceptions or cr.deviations):
            continue
        lines += ["", f"## {cr.control_id} {cr.definition.title}", ""]
        for r in cr.ipe_exceptions:
            keys = ", ".join(f"`{d.key}`" for d in r.unexplained)
            lines.append(f"- **IPE exception {r.check_id}** ({r.population}): {keys}")
        for d in cr.deviations:
            where = "sample" if d.in_sample else "outside sample"
            sub = f" / `{d.sub_item}`" if d.sub_item else ""
            lines.append(f"- **{d.deviation_id}** ({where}) attribute {d.attribute_id} "
                         f"{d.attribute_name}, `{d.occurrence_key}`{sub}: "
                         f"{_brief(d.condition, cr.control_id + ' workpaper')}")
        for n in cr.conclusion_notes:
            lines.append(f"- _{n}_")

    fw = run.ctx.frameworks
    if fw.loaded:
        lines += ["", "## Framework mappings", "",
                  "| Control | " + " | ".join(f.spec.framework for f in fw.loaded) + " |",
                  "|---|" + "---|" * len(fw.loaded)]
        for cr in run.controls:
            cells = []
            for f in fw.loaded:
                ms = [m for m in fw.for_control(cr.control_id) if m.framework == f.spec.framework]
                cells.append(", ".join(m.item_id + ("" if m.strength == "Direct" else " (partial)")
                                       for m in ms) or "not mapped")
            lines.append(f"| {cr.control_id} | " + " | ".join(cells) + " |")

    lines += ["", "Workpapers: " + ", ".join(f"`{p.name}`" for p in run.outputs.values()), ""]
    path.write_text("\n".join(lines), encoding="utf-8", newline="\n")
    return path
