"""The version in pyproject.toml is the one recorded in run manifests and workpapers."""

from __future__ import annotations

import tomllib
from pathlib import Path

from itgc import __version__


def test_version_matches_pyproject() -> None:
    pyproject = Path(__file__).resolve().parents[1] / "pyproject.toml"
    assert tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["version"] == __version__
