"""Command-line interface: `itgc run --demo`, `itgc list-controls`, `itgc verify`."""

from __future__ import annotations

from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.table import Table

from itgc.config import load_config, load_demo_config
from itgc.engine import registry
from itgc.engine.models import Conclusion, RunOptions
from itgc.engine.runner import run as run_engine
from itgc.ipe.verify import verify_run
from itgc.workpaper import write_outputs

app = typer.Typer(add_completion=False, no_args_is_help=True,
                  help="ITGC evidence collection with IPE validation and SOX workpapers.")
console = Console()


@app.command()
def run(
    demo: Annotated[bool, typer.Option("--demo", help="Run on bundled synthetic data; "
                                                      "no credentials needed.")] = False,
    config: Annotated[Path | None, typer.Option("--config", "-c", help="Run configuration "
                                                "YAML (see itgc.example.yaml).")] = None,
    controls: Annotated[list[str] | None, typer.Option("--control", help="Control ID to run; "
                                                       "repeatable. Default: all.")] = None,
    out: Annotated[Path, typer.Option("--out", help="Directory for run output.")] = Path("runs"),
    full_population: Annotated[bool, typer.Option(
        "--full-population",
        help="Also test automated attributes for every occurrence outside the sample. "
             "Deviations found are reported separately; the sample stays the test of record.",
    )] = False,
    strict_ipe: Annotated[bool, typer.Option(
        "--strict-ipe", help="Do not test a control whose population has an unresolved IPE "
                             "exception.")] = False,
) -> None:
    """Collect evidence, validate populations (IPE), sample, test and write workpapers."""
    if demo == (config is not None):
        raise typer.BadParameter("give exactly one of --demo or --config")
    cfg = load_demo_config() if demo else load_config(config)  # type: ignore[arg-type]
    result = run_engine(cfg, demo=demo, out_dir=out, control_ids=controls,
                        options=RunOptions(full_population=full_population,
                                           strict_ipe=strict_ipe))
    write_outputs(result)

    t = Table(title=f"{cfg.engagement.entity}  {cfg.period.label}", show_lines=False)
    for col in ("Control", "IPE exceptions", "Items tested", "Deviations (sample)",
                "Deviations (outside)", "Conclusion"):
        t.add_column(col)
    for cr in result.controls:
        style = "green" if cr.conclusion is Conclusion.EFFECTIVE else "red"
        t.add_row(cr.control_id, str(len(cr.ipe_exceptions)),
                  str(len(cr.sample.items)) if cr.sample else "-",
                  str(len(cr.sample_deviations)),
                  str(len(cr.outside_deviations)) if cr.full_population_performed else "n/e",
                  f"[{style}]{cr.conclusion.value}[/{style}]")
    console.print(t)
    console.print(f"Run directory: [bold]{result.run_dir}[/bold]")
    for name, path in result.outputs.items():
        console.print(f"  {name}: {path.relative_to(result.run_dir)}")


@app.command("list-controls")
def list_controls() -> None:
    """List registered controls."""
    t = Table()
    for col in ("Control", "Title", "Domain", "Frequency", "Attributes", "IPE checks"):
        t.add_column(col)
    for cid, cls in registry.discover().items():
        d = cls.definition
        t.add_row(cid, d.title, d.domain, d.frequency, str(len(d.attributes)),
                  str(len(d.ipe_checks)))
    console.print(t)


@app.command()
def verify(run_dir: Annotated[Path, typer.Argument(help="A run directory under runs/.")]) -> None:
    """Recompute every evidence hash and the manifest hash for a run."""
    rep = verify_run(run_dir)
    if rep.ok:
        console.print(f"[green]OK[/green]: {rep.checked} evidence file(s) and manifest verified.")
        return
    for f in rep.failures:
        console.print(f"[red]FAIL[/red] {f}")
    raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
