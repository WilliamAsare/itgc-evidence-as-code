"""Orchestrates a run: collect -> IPE -> gate -> sample -> test -> conclude.

Conclusion rules (in priority order):
  1. Any unresolved IPE exception -> "Not concluded: IPE exception unresolved".
     A control relying on an unvalidated population can never be "Effective".
     With --strict-ipe, testing is not performed at all.
  2. Any deviation in the sample, or any deviation identified outside the
     sample (with --full-population) -> "Exceptions noted".
  3. Otherwise -> "Effective".
"""

from __future__ import annotations

import json
import platform
import subprocess
import uuid
from collections.abc import Callable
from contextlib import suppress
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from itgc import __version__
from itgc.adapters.sources import MissingSourceError, SourceBundle, build_sources
from itgc.config import RunConfig
from itgc.controls.base import Control, ControlDefinition
from itgc.engine import registry
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import (
    Conclusion,
    Deviation,
    ItemTest,
    Occurrence,
    Result,
    RunOptions,
    Sample,
    Table,
)
from itgc.engine.sampling import select_sample
from itgc.frameworks import load_frameworks
from itgc.ipe.evidence_store import EvidenceStore, sha256_bytes
from itgc.ipe.models import EvidenceRecord, IPECheckResult, IPEResult

MANIFEST = "run_manifest.json"


@dataclass(frozen=True)
class ResultCounts:
    """The five figures every output reports for a control.

    An item with exceptions is one tested item that failed at least one attribute. An
    attribute deviation is one line on the Exceptions tab, so an item that fails three
    attributes is one item with exceptions and three attribute deviations. The outside
    figures are None when full-population testing was not performed.
    """

    items_tested: int
    items_with_exceptions: int
    attribute_deviations: int
    outside_items_with_exceptions: int | None
    outside_attribute_deviations: int | None

    def rows(self, not_evaluated: str = "Not evaluated") -> list[tuple[str, int | str]]:
        """(label, value) pairs, in the order and wording used in every output."""
        def outside(n: int | None) -> int | str:
            return not_evaluated if n is None else n

        return [
            ("Items tested", self.items_tested),
            ("Items with exceptions (in sample)", self.items_with_exceptions),
            ("Attribute deviations (in sample)", self.attribute_deviations),
            ("Items with exceptions (outside sample)",
             outside(self.outside_items_with_exceptions)),
            ("Attribute deviations (outside sample)",
             outside(self.outside_attribute_deviations)),
        ]


COUNT_LABELS = [label for label, _ in ResultCounts(0, 0, 0, None, None).rows()]


def _items_with_exceptions(tests: list[ItemTest]) -> int:
    return sum(any(r.result is Result.EXCEPTION for r in t.results) for t in tests)


@dataclass
class ControlResult:
    definition: ControlDefinition
    population_tables: list[Table]
    occurrences: list[Occurrence]
    ipe_results: list[IPECheckResult]
    sample: Sample | None
    sample_tests: list[ItemTest]
    outside_tests: list[ItemTest]
    deviations: list[Deviation]
    conclusion: Conclusion
    testing_status: str
    conclusion_notes: list[str]
    evidence: list[EvidenceRecord]
    full_population_performed: bool

    @property
    def control_id(self) -> str:
        return self.definition.control_id

    @property
    def ipe_exceptions(self) -> list[IPECheckResult]:
        return [r for r in self.ipe_results if r.result is IPEResult.EXCEPTION]

    @property
    def sample_deviations(self) -> list[Deviation]:
        return [d for d in self.deviations if d.in_sample]

    @property
    def outside_deviations(self) -> list[Deviation]:
        return [d for d in self.deviations if not d.in_sample]

    @property
    def counts(self) -> ResultCounts:
        full = self.full_population_performed
        return ResultCounts(
            items_tested=len(self.sample_tests),
            items_with_exceptions=_items_with_exceptions(self.sample_tests),
            attribute_deviations=len(self.sample_deviations),
            outside_items_with_exceptions=(
                _items_with_exceptions(self.outside_tests) if full else None),
            outside_attribute_deviations=len(self.outside_deviations) if full else None,
        )


@dataclass
class RunResult:
    ctx: RunContext
    run_dir: Path
    controls: list[ControlResult]
    manifest_sha256: str
    outputs: dict[str, Path] = field(default_factory=dict)


def new_run_id(now: datetime) -> str:
    return f"{now.strftime('%Y%m%dT%H%M%SZ')}_{uuid.uuid4().hex[:6]}"


def _git_commit() -> str | None:
    try:
        out = subprocess.run(
            ["git", "rev-parse", "--short", "HEAD"],
            capture_output=True, text=True, timeout=5, cwd=Path(__file__).parent, check=False,
        )
        return out.stdout.strip() or None
    except (OSError, subprocess.SubprocessError):
        return None


def _deviations(
    definition: ControlDefinition, tests: list[ItemTest], prefix: str, in_sample: bool
) -> list[Deviation]:
    out: list[Deviation] = []
    for t in tests:
        for r in t.results:
            if r.result is not Result.EXCEPTION:
                continue
            attr = definition.attribute(r.attribute_id)
            out.append(
                Deviation(
                    deviation_id=f"{definition.control_id}.{prefix}-{len(out) + 1:02d}",
                    control_id=definition.control_id,
                    attribute_id=attr.id,
                    attribute_name=attr.name,
                    occurrence_key=t.occurrence.key,
                    sub_item=r.sub_item,
                    condition=r.comment,
                    criteria=attr.criteria,
                    effect=definition.deviation_effect,
                    evidence_refs=r.evidence_refs,
                    in_sample=in_sample,
                )
            )
    return out


def _run_tests(
    control: Control[Any],
    pops: Any,
    ctx: RunContext,
    occs: list[Occurrence],
    attributes: list[str],
    in_sample: bool,
) -> list[ItemTest]:
    return [
        ItemTest(o, control.test(o, pops, ctx, attributes), in_sample, attributes) for o in occs
    ]


def evaluate_control(control: Control[Any], pops: Any, ctx: RunContext) -> ControlResult:
    d = control.definition
    ipe = control.ipe_checks(pops, ctx)
    for r in ipe:
        if not r.alternative_procedures and (cdef := d.ipe_check(r.check_id)):
            r.alternative_procedures = list(cdef.alternative_procedures)
    ipe_open = [r for r in ipe if r.result is IPEResult.EXCEPTION]
    occs = control.occurrences(pops, ctx)
    tables = control.population_tables(pops, ctx)
    notes: list[str] = []

    sample: Sample | None = None
    sample_tests: list[ItemTest] = []
    outside_tests: list[ItemTest] = []
    full_pop_done = False

    if ipe_open and ctx.options.strict_ipe:
        status = (
            "Testing not performed: --strict-ipe is set and the population has "
            f"{len(ipe_open)} unresolved IPE exception(s)."
        )
    else:
        sample = select_sample(
            occs,
            required_size=ctx.config.sample_size(d.frequency) if not d.tested_in_full else 0,
            seed=ctx.config.sampling.seed,
            control_id=d.control_id,
            tested_in_full=d.tested_in_full,
        )
        all_attrs = [a.id for a in d.attributes]
        sample_tests = _run_tests(
            control, pops, ctx, [i.occurrence for i in sample.items], all_attrs, True
        )
        status = f"Testing performed on {len(sample.items)} of {len(occs)} occurrence(s)."
        if ctx.options.full_population:
            auto = [a.id for a in d.attributes if a.automated]
            rest = [o for o in occs if o.key not in sample.keys]
            outside_tests = _run_tests(control, pops, ctx, rest, auto, False)
            full_pop_done = True
            status += (
                f" Full-population testing of automated attribute(s) {', '.join(auto)} "
                f"performed on the remaining {len(rest)} occurrence(s)."
            )
        if ipe_open:
            status += " Results are qualified by the unresolved IPE exception(s)."

    deviations = _deviations(d, sample_tests, "DEV", True) + _deviations(
        d, outside_tests, "OOS", False
    )

    if ipe_open:
        conclusion = Conclusion.NOT_CONCLUDED_IPE
        ids = sorted({r.check_id for r in ipe_open})
        notes.append(
            f"The population could not be validated ({', '.join(ids)}). No conclusion on "
            "operating effectiveness can be reached until the IPE exception is resolved or "
            "the alternative procedures below are performed."
        )
    elif any(dv.in_sample for dv in deviations):
        conclusion = Conclusion.EXCEPTIONS
    elif deviations:
        conclusion = Conclusion.EXCEPTIONS
        notes.append(
            "No deviations were noted in the sample of record, but deviations were "
            "identified outside the sample. Known deviations must be evaluated; the control "
            "is not concluded effective."
        )
    else:
        conclusion = Conclusion.EFFECTIVE

    return ControlResult(
        definition=d,
        population_tables=tables,
        occurrences=occs,
        ipe_results=ipe,
        sample=sample,
        sample_tests=sample_tests,
        outside_tests=outside_tests,
        deviations=deviations,
        conclusion=conclusion,
        testing_status=status,
        conclusion_notes=notes,
        evidence=ctx.store.for_control(d.control_id),
        full_population_performed=full_pop_done,
    )


def write_manifest(ctx: RunContext, control_ids: list[str]) -> str:
    cfg = ctx.config
    manifest = {
        "run_id": ctx.run_id,
        "mode": ctx.mode,
        "started_at_utc": ctx.started_at.isoformat(),
        "data_as_of_utc": ctx.as_of.isoformat(),
        "tool": {"name": "itgc-evidence-as-code", "version": __version__, "git": _git_commit()},
        "python": platform.python_version(),
        "engagement": cfg.engagement.model_dump(mode="json"),
        "period": cfg.period.model_dump(mode="json"),
        "config_sha256": cfg.source_sha256,
        "config": cfg.model_dump(mode="json"),
        "options": {
            "full_population": ctx.options.full_population,
            "strict_ipe": ctx.options.strict_ipe,
        },
        "sampling_seed": cfg.sampling.seed,
        "controls": control_ids,
        "framework_mappings": ctx.frameworks.manifest(),
        "evidence": [r.to_dict() for r in ctx.store.records],
    }
    raw = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (ctx.store.run_dir / MANIFEST).write_bytes(raw)
    digest = sha256_bytes(raw)
    (ctx.store.run_dir / (MANIFEST + ".sha256")).write_bytes(f"{digest}  {MANIFEST}\n".encode())
    return digest


def _remove_empty_dirs(path: Path) -> None:
    """Remove a run directory left with no files. A directory holding any file is kept."""
    for d in sorted((p for p in path.rglob("*") if p.is_dir()),
                    key=lambda p: len(p.parts), reverse=True):
        with suppress(OSError):
            d.rmdir()
    with suppress(OSError):
        path.rmdir()


def run(
    cfg: RunConfig,
    *,
    demo: bool,
    out_dir: Path,
    control_ids: list[str] | None = None,
    options: RunOptions | None = None,
    sources_factory: Callable[[RunConfig, EvidenceStore], SourceBundle] | None = None,
) -> RunResult:
    options = options or RunOptions()
    available = registry.discover()
    ids = [c.upper() for c in control_ids] if control_ids else list(available)
    classes = [registry.get(c) for c in ids]

    started = datetime.now(UTC)
    run_id = new_run_id(started)
    run_dir = out_dir / run_id
    mode = "demo" if demo else "live"
    store = EvidenceStore(run_dir, mode)
    ctx = RunContext(
        run_id=run_id,
        mode=mode,
        config=cfg,
        options=options,
        store=store,
        calendar=BusinessCalendar(cfg.holidays),
        started_at=started,
        frameworks=load_frameworks([p for p in map(cfg.resolve, cfg.framework_mappings) if p]),
    )
    sources = (
        sources_factory(cfg, store) if sources_factory else build_sources(cfg, store, demo=demo)
    )

    ctx.data_as_of = sources.data_as_of

    # Check every control's sources before collecting anything, so a configuration gap
    # fails fast instead of after other controls' evidence has been extracted.
    try:
        for cls in classes:
            sources.require(cls.requires, cls.definition.control_id)
    except MissingSourceError:
        _remove_empty_dirs(run_dir)
        raise

    # 1. Collect every population through the evidence store.
    collected: list[tuple[Control[Any], Any]] = []
    for cls in classes:
        control = cls()
        store.active_control = cls.definition.control_id
        collected.append((control, control.collect(sources, ctx)))
    store.active_control = None

    # 2. Freeze the evidence: checksums and manifest before any testing.
    store.write_checksums()
    manifest_sha = write_manifest(ctx, ids)
    store.frozen = True

    # 3. IPE, sampling, testing, conclusion.
    results = [evaluate_control(c, pops, ctx) for c, pops in collected]
    return RunResult(ctx=ctx, run_dir=run_dir, controls=results, manifest_sha256=manifest_sha)
