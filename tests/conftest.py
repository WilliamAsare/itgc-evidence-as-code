from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from itgc.config import RunConfig, load_demo_config
from itgc.engine.models import RunOptions
from itgc.engine.runner import RunResult, run
from itgc.ipe.models import EvidenceRecord, Sourced
from itgc.workpaper import write_outputs


@pytest.fixture(scope="session")
def demo_cfg() -> RunConfig:
    return load_demo_config()


@pytest.fixture(scope="session")
def demo_run(tmp_path_factory: pytest.TempPathFactory, demo_cfg: RunConfig) -> RunResult:
    result = run(demo_cfg, demo=True, out_dir=tmp_path_factory.mktemp("runs"))
    write_outputs(result)
    return result


@pytest.fixture(scope="session")
def demo_run_full(tmp_path_factory: pytest.TempPathFactory, demo_cfg: RunConfig) -> RunResult:
    result = run(demo_cfg, demo=True, out_dir=tmp_path_factory.mktemp("runs_full"),
                 options=RunOptions(full_population=True))
    write_outputs(result)
    return result


def fake_evidence(eid: str = "E-999", as_of: datetime | None = None) -> EvidenceRecord:
    now = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
    return EvidenceRecord(
        evidence_id=eid, source_system="test", adapter="test", call="test", parameters={},
        started_at=now, completed_at=now, record_count=0, raw_path="evidence/x", sha256="0" * 64,
        size_bytes=0, mode="demo", source_as_of=as_of or now,
    )


def sourced(value: Any, eid: str = "E-999") -> Sourced[Any]:
    return Sourced(value, fake_evidence(eid))


@pytest.fixture
def tmp_run_dir(tmp_path: Path) -> Path:
    return tmp_path / "run"
