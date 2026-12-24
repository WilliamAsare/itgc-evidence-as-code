"""Conclusion rules, independent of any real control (uses a stub plugin)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from itgc.config import RunConfig
from itgc.controls.base import Control, ControlDefinition
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Conclusion, Occurrence, Result, RunOptions, Table
from itgc.engine.runner import ResultCounts, evaluate_control
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult

DEF = ControlDefinition.model_validate({
    "control_id": "ZZ-01", "title": "Stub", "domain": "Test", "objective": "o", "risk": "r",
    "frequency": "weekly", "nature": "Manual", "control_type": "Detective", "key_control": True,
    "control_owner": "x",
    "population": {"description": "d", "sources": ["s"], "sampling_unit": "u"},
    "test_procedures": ["p"],
    "attributes": [
        {"id": "A", "name": "auto", "description": "d", "criteria": "c", "procedure": "p"},
        {"id": "B", "name": "judgement", "description": "d", "criteria": "c", "procedure": "p",
         "automated": False},
    ],
    "ipe_checks": [{"id": "IPE-ZZ-01", "type": "Completeness", "description": "d",
                    "alternative_procedures": ["Do the alternative thing."]}],
    "deviation_effect": "e",
})


class Stub(Control[dict[str, Any]]):
    definition = DEF

    def collect(self, sources: Any, ctx: RunContext) -> dict[str, Any]:
        return {}

    def ipe_checks(self, pops: dict[str, Any], ctx: RunContext) -> list[IPECheckResult]:
        b = ["k1", "k2"] if pops.get("ipe_ok", True) else ["k1"]
        return [reconcile_keys(check_id="IPE-ZZ-01", population="p", description="d",
                               source_a="A", keys_a=["k1", "k2"], source_b="B", keys_b=b,
                               only_in_a_label="x", only_in_b_label="y")]

    def occurrences(self, pops: dict[str, Any], ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(f"W{i:02d}", f"week {i}") for i in range(20)]

    def test(self, occurrence: Occurrence, pops: dict[str, Any], ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        bad = pops.get("bad", set())
        return [AttributeResult(a, Result.EXCEPTION if occurrence.key in bad else Result.PASS,
                                "c") for a in attributes]

    def population_tables(self, pops: dict[str, Any], ctx: RunContext) -> list[Table]:
        return []


@pytest.fixture
def make_ctx(demo_cfg: RunConfig, tmp_path: Path) -> Any:
    def make(**opts: bool) -> RunContext:
        return RunContext("t", "demo", demo_cfg, RunOptions(**opts),
                          EvidenceStore(tmp_path / str(len(opts)) / str(sorted(opts.items())),
                                        "demo"),
                          BusinessCalendar(), datetime.now(UTC))
    return make


def _sampled_and_unsampled(ctx: RunContext) -> tuple[set[str], set[str]]:
    r = evaluate_control(Stub(), {}, ctx)
    assert r.sample is not None
    keys = r.sample.keys
    return keys, {o.key for o in r.occurrences} - keys


def test_clean_control_is_effective(make_ctx: Any) -> None:
    r = evaluate_control(Stub(), {}, make_ctx())
    assert r.conclusion is Conclusion.EFFECTIVE
    assert len(r.sample_tests) == 5  # weekly -> 5


def test_ipe_exception_never_effective_even_with_clean_sample(make_ctx: Any) -> None:
    r = evaluate_control(Stub(), {"ipe_ok": False}, make_ctx())
    assert r.conclusion is Conclusion.NOT_CONCLUDED_IPE
    assert r.sample_tests and not r.deviations  # testing still performed by default
    assert "qualified" in r.testing_status
    assert r.ipe_exceptions[0].alternative_procedures == ["Do the alternative thing."]


def test_strict_ipe_blocks_testing(make_ctx: Any) -> None:
    r = evaluate_control(Stub(), {"ipe_ok": False}, make_ctx(strict_ipe=True))
    assert r.conclusion is Conclusion.NOT_CONCLUDED_IPE
    assert r.sample is None and not r.sample_tests
    assert "not performed" in r.testing_status


def test_sample_deviation_gives_exceptions_conclusion(make_ctx: Any) -> None:
    ctx = make_ctx()
    sampled, _ = _sampled_and_unsampled(ctx)
    r = evaluate_control(Stub(), {"bad": {sorted(sampled)[0]}}, ctx)
    assert r.conclusion is Conclusion.EXCEPTIONS
    assert {d.attribute_id for d in r.sample_deviations} == {"A", "B"}


def test_full_population_only_tests_automated_attributes_outside_sample(make_ctx: Any) -> None:
    ctx = make_ctx(full_population=True)
    _, unsampled = _sampled_and_unsampled(make_ctx())
    target = sorted(unsampled)[0]
    r = evaluate_control(Stub(), {"bad": {target}}, ctx)
    assert len(r.outside_tests) == 15
    assert all(t.attributes_tested == ["A"] for t in r.outside_tests)
    assert not r.sample_deviations
    assert [(d.occurrence_key, d.attribute_id, d.in_sample) for d in r.deviations] == [
        (target, "A", False)]
    # Known deviations outside the sample prevent an "Effective" conclusion.
    assert r.conclusion is Conclusion.EXCEPTIONS
    assert any("outside the sample" in n for n in r.conclusion_notes)


def test_without_full_population_outside_deviations_are_not_evaluated(make_ctx: Any) -> None:
    _, unsampled = _sampled_and_unsampled(make_ctx())
    r = evaluate_control(Stub(), {"bad": set(unsampled)}, make_ctx())
    assert r.conclusion is Conclusion.EFFECTIVE
    assert not r.outside_tests and not r.full_population_performed
    assert r.counts == ResultCounts(5, 0, 0, None, None)
    assert dict(r.counts.rows())["Items with exceptions (outside sample)"] == "Not evaluated"


def test_counts_separate_items_from_attribute_deviations(make_ctx: Any) -> None:
    """One item failing both attributes is one item with exceptions, two deviations. Outside
    the sample only the automated attribute is tested."""
    sampled, unsampled = _sampled_and_unsampled(make_ctx())
    bad = {*sorted(sampled)[:2], *sorted(unsampled)[:3]}
    r = evaluate_control(Stub(), {"bad": bad}, make_ctx(full_population=True))
    assert r.counts == ResultCounts(
        items_tested=5, items_with_exceptions=2, attribute_deviations=4,
        outside_items_with_exceptions=3, outside_attribute_deviations=3)


def test_counts_when_testing_was_blocked(make_ctx: Any) -> None:
    r = evaluate_control(Stub(), {"ipe_ok": False}, make_ctx(strict_ipe=True))
    assert r.counts == ResultCounts(0, 0, 0, None, None)


def test_missing_source_fails_before_any_collection(demo_cfg: RunConfig, tmp_path: Path) -> None:
    """Found on a live run: AC-03's missing GitHub source surfaced only after AC-01's
    evidence had been extracted, as a raw traceback, leaving an empty run directory."""
    import dataclasses

    from itgc.adapters.sources import MissingSourceError, build_sources
    from itgc.engine.runner import run

    def no_github(cfg: RunConfig, store: EvidenceStore) -> Any:
        return dataclasses.replace(build_sources(cfg, store, demo=True), code_host=None)

    with pytest.raises(MissingSourceError, match="AC-03 needs source"):
        run(demo_cfg, demo=True, out_dir=tmp_path, control_ids=["AC-01", "AC-03"],
            sources_factory=no_github)
    assert list(tmp_path.iterdir()) == []


def test_cli_reports_missing_source_without_traceback(monkeypatch: pytest.MonkeyPatch) -> None:
    from typer.testing import CliRunner

    from itgc import cli
    from itgc.adapters.sources import MissingSourceError

    def fail(*_: Any, **__: Any) -> Any:
        raise MissingSourceError("AC-03 needs source(s) code_host")

    monkeypatch.setattr(cli, "run_engine", fail)
    out = CliRunner().invoke(cli.app, ["run", "--demo"], terminal_width=200)
    assert out.exit_code == 2
    assert "Configuration error: AC-03 needs source(s) code_host" in out.output
    assert "Traceback" not in out.output
