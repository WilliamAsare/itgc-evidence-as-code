"""Demo results must not depend on when the demo is run.

The bundled data is a snapshot taken at a fixed time (aws/fixture.yaml captured_at). Controls
measure "now" from ctx.as_of, which in demo mode is that snapshot time, not the wall clock.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta, tzinfo
from pathlib import Path

import pytest

from itgc.config import RunConfig
from itgc.engine import runner
from itgc.engine.runner import RunResult, run

SNAPSHOT = datetime(2026, 12, 19, 15, 30, 14, tzinfo=UTC)


def clock(at: datetime) -> type[datetime]:
    class Clock(datetime):
        @classmethod
        def now(cls, tz: tzinfo | None = None) -> datetime:  # type: ignore[override]
            return at
    return Clock


def findings(r: RunResult) -> dict[str, object]:
    return {c.control_id: (c.conclusion.value,
                           sorted(x.check_id for x in c.ipe_exceptions),
                           sorted((d.attribute_id, d.occurrence_key, d.sub_item, d.condition)
                                  for d in c.deviations))
            for c in r.controls}


def test_demo_is_measured_at_the_snapshot(demo_run: RunResult) -> None:
    assert demo_run.ctx.data_as_of == SNAPSHOT and demo_run.ctx.as_of == SNAPSHOT
    manifest = json.loads((demo_run.run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert manifest["data_as_of_utc"] == SNAPSHOT.isoformat()
    assert "**Data as of:** 2026-12-19 15:30:14 UTC (bundled demo snapshot)" in (
        demo_run.run_dir / "summary.md").read_text(encoding="utf-8")


def test_demo_results_do_not_change_a_year_later(
        demo_cfg: RunConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    results = []
    for i, at in enumerate([SNAPSHOT + timedelta(minutes=1),
                            datetime(2027, 12, 20, 21, 0, tzinfo=UTC)]):
        monkeypatch.setattr(runner, "datetime", clock(at))
        r = run(demo_cfg, demo=True, out_dir=tmp_path / str(i))
        assert r.ctx.started_at == at and r.ctx.as_of == SNAPSHOT
        results.append(findings(r))
    assert results[0] == results[1]
