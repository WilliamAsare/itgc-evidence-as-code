from __future__ import annotations

from datetime import date
from pathlib import Path

import pytest
from pydantic import ValidationError

from itgc.config import RunConfig, load_config
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.models import Occurrence
from itgc.engine.sampling import select_sample

# ---------------------------------------------------------------- config


def test_demo_config_period_comes_from_file(demo_cfg: RunConfig) -> None:
    assert demo_cfg.period.start == date(2025, 10, 1)
    assert demo_cfg.period.end == date(2026, 9, 30)
    assert demo_cfg.period.label == "FY2026"
    assert len(demo_cfg.source_sha256) == 64


def test_period_is_configurable_and_paths_resolve(tmp_path: Path) -> None:
    cfg_file = tmp_path / "itgc.yaml"
    cfg_file.write_text(
        "engagement: {entity: Test Co}\n"
        "period: {start: 2024-01-01, end: 2024-12-31, label: CY2024}\n"
        "sampling: {seed: 7}\n"
        "sources: {hr_roster: data/hr.csv}\n",
        encoding="utf-8",
    )
    cfg = load_config(cfg_file)
    assert cfg.period.label == "CY2024"
    assert cfg.period.contains(date(2024, 6, 30))
    assert not cfg.period.contains(date(2025, 1, 1))
    assert cfg.resolve(cfg.sources.hr_roster) == (tmp_path / "data" / "hr.csv").resolve()
    assert cfg.sample_size("quarterly") == 2
    assert cfg.sample_size("recurring") == 25


def test_period_end_before_start_rejected() -> None:
    with pytest.raises(ValidationError, match="end is before start"):
        RunConfig.model_validate({
            "engagement": {"entity": "x"},
            "period": {"start": "2026-01-01", "end": "2025-01-01", "label": "bad"},
            "sampling": {"seed": 1},
        })


def test_unknown_config_keys_rejected() -> None:
    with pytest.raises(ValidationError):
        RunConfig.model_validate({
            "engagement": {"entity": "x"},
            "period": {"start": "2025-01-01", "end": "2025-12-31", "label": "y"},
            "sampling": {"seed": 1},
            "sampel_sizes": {},
        })


# -------------------------------------------------------------- calendar


def test_business_days() -> None:
    cal = BusinessCalendar([date(2026, 5, 25)])  # Memorial Day
    assert cal.business_days_between(date(2026, 4, 14), date(2026, 5, 11)) == 19
    assert cal.business_days_between(date(2026, 5, 22), date(2026, 5, 26)) == 1  # Fri -> Tue
    assert cal.business_days_between(date(2026, 1, 9), date(2026, 1, 12)) == 1  # Fri -> Mon
    assert cal.business_days_between(date(2026, 1, 9), date(2026, 1, 9)) == 0
    assert cal.business_days_between(date(2026, 1, 12), date(2026, 1, 9)) == -1


# -------------------------------------------------------------- sampling


def _occs(n: int) -> list[Occurrence]:
    return [Occurrence(key=f"K{i:03d}", label=str(i)) for i in range(n)]


def test_sample_is_reproducible_and_order_independent() -> None:
    occs = _occs(100)
    a = select_sample(occs, required_size=25, seed=42, control_id="CM-01")
    b = select_sample(list(reversed(occs)), required_size=25, seed=42, control_id="CM-01")
    assert [i.occurrence.key for i in a.items] == [i.occurrence.key for i in b.items]
    assert len(a.keys) == 25
    assert a.seed_material == "42:CM-01"


def test_sample_seeded_per_control() -> None:
    occs = _occs(100)
    a = select_sample(occs, required_size=25, seed=42, control_id="CM-01")
    b = select_sample(occs, required_size=25, seed=42, control_id="AC-02")
    assert a.keys != b.keys


def test_small_population_selected_in_full() -> None:
    s = select_sample(_occs(2), required_size=2, seed=1, control_id="X")
    assert len(s.items) == 2 and s.seed_material is None
    assert "All 2 items selected" in s.method


def test_tested_in_full_controls_not_sampled() -> None:
    s = select_sample(_occs(3), required_size=0, seed=1, control_id="X", tested_in_full=True)
    assert len(s.items) == 3
    assert s.method.startswith("Not sampled")
