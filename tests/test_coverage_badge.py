"""The script CI uses to publish the coverage badge."""

from __future__ import annotations

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "coverage_badge.py"


def load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("coverage_badge", SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.parametrize(("pct", "message", "colour"), [
    (98.11, "98%", "brightgreen"), (90.0, "90%", "brightgreen"), (89.99, "89%", "green"),
    (75.5, "75%", "yellowgreen"), (60.0, "60%", "yellow"), (12.3, "12%", "red"),
])
def test_endpoint(pct: float, message: str, colour: str) -> None:
    assert load().endpoint(pct) == {"schemaVersion": 1, "label": "coverage",
                                    "message": message, "color": colour}


def test_summary() -> None:
    report = {"totals": {"percent_covered": 98.1115, "covered_lines": 7741,
                         "num_statements": 7890, "missing_lines": 149}}
    assert load().summary(report) == ("### Coverage: 98.11%\n\n7,741 of 7,890 statements "
                                      "covered (149 not run).\n")
