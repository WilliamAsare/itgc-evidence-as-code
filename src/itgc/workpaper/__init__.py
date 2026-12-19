"""Workpaper outputs: per-control Excel, roll-up, and Markdown summary."""

from __future__ import annotations

from pathlib import Path

from itgc.engine.runner import RunResult


def write_outputs(run: RunResult) -> dict[str, Path]:
    from itgc.workpaper.excel import write_control_workpaper
    from itgc.workpaper.markdown import write_markdown
    from itgc.workpaper.rollup import write_rollup

    wp_dir = run.run_dir / "workpapers"
    for cr in run.controls:
        run.outputs[cr.control_id] = write_control_workpaper(cr, run, wp_dir)
    run.outputs["ROLLUP"] = write_rollup(run, run.run_dir)
    run.outputs["SUMMARY"] = write_markdown(run, run.run_dir / "summary.md")
    return run.outputs
