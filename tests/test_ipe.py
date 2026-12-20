from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path

import pytest

from itgc.ipe.checks import compare_fields, foot_total, reconcile_keys
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPEResult
from itgc.ipe.verify import verify_run

NOW = datetime(2026, 12, 19, tzinfo=UTC)


def _capture(store: EvidenceStore, rel: str, raw: bytes) -> None:
    store.capture(relpath=rel, raw=raw, source_system="s", adapter="a", call="c", parameters={},
                  started_at=NOW, completed_at=NOW, record_count=1)


# ------------------------------------------------------------ evidence store


def test_capture_writes_raw_bytes_and_hash(tmp_run_dir: Path) -> None:
    store = EvidenceStore(tmp_run_dir, "demo")
    raw = b"user,arn\r\nalice,arn:1\r\n"  # CRLF preserved exactly
    rec = store.capture(relpath="aws/iam/x.csv", raw=raw, source_system="AWS", adapter="aws",
                        call="iam:Get", parameters={"a": 1}, started_at=NOW, completed_at=NOW,
                        record_count=1)
    assert rec.evidence_id == "E-001"
    assert rec.sha256 == hashlib.sha256(raw).hexdigest()
    assert (tmp_run_dir / "evidence" / "aws" / "iam" / "x.csv").read_bytes() == raw
    assert rec.raw_path == "evidence/aws/iam/x.csv"


def test_capture_is_write_once(tmp_run_dir: Path) -> None:
    store = EvidenceStore(tmp_run_dir, "demo")
    _capture(store, "a.json", b"1")
    _capture(store, "a.json", b"2")
    first, second = store.records
    assert (first.raw_path, second.raw_path) == ("evidence/a.json", "evidence/a.2.json")
    assert (tmp_run_dir / "evidence" / "a.json").read_bytes() == b"1"
    assert (tmp_run_dir / "evidence" / "a.2.json").read_bytes() == b"2"


def test_capture_rejects_path_escape(tmp_run_dir: Path) -> None:
    store = EvidenceStore(tmp_run_dir, "demo")
    with pytest.raises(ValueError):
        _capture(store, "../outside.json", b"x")


def test_active_control_tagging(tmp_run_dir: Path) -> None:
    store = EvidenceStore(tmp_run_dir, "demo")
    store.active_control = "AC-01"
    _capture(store, "a.json", b"1")
    rec = store.records[0]
    store.tag_active(rec)
    store.active_control = "AC-03"
    store.tag_active(rec)
    assert rec.controls == ["AC-01", "AC-03"]
    assert store.for_control("AC-03") == [rec]


def test_checksums_file_is_sha256sum_compatible(tmp_run_dir: Path) -> None:
    store = EvidenceStore(tmp_run_dir, "demo")
    _capture(store, "aws/a.json", b"hello")
    path = store.write_checksums()
    assert path.read_text(encoding="utf-8") == (
        f"{hashlib.sha256(b'hello').hexdigest()}  aws/a.json\n"
    )


def test_verify_detects_tampering(demo_run_full: object, tmp_path: Path) -> None:
    import shutil

    from itgc.engine.runner import RunResult

    assert isinstance(demo_run_full, RunResult)
    copy = tmp_path / "copy"
    shutil.copytree(demo_run_full.run_dir, copy)
    assert verify_run(copy).ok
    target = copy / "evidence" / "client" / "access_review_lines.csv"
    target.write_bytes(target.read_bytes().replace(b"Revoke", b"Retain", 1))
    rep = verify_run(copy)
    assert not rep.ok
    assert any("access_review_lines.csv" in f for f in rep.failures)


# ------------------------------------------------------------ check primitives


def test_reconcile_keys_pass() -> None:
    r = reconcile_keys(check_id="T", population="p", description="d", source_a="A",
                       keys_a=["a", "b"], source_b="B", keys_b=["b", "a"],
                       only_in_a_label="only A", only_in_b_label="only B")
    assert r.result is IPEResult.PASS and r.matched == 2 and not r.differences


def test_reconcile_keys_explained_vs_unexplained() -> None:
    r = reconcile_keys(
        check_id="T", population="p", description="d", source_a="A", keys_a=["a", "b", "late"],
        source_b="B", keys_b=["a", "ghost"], only_in_a_label="In A only",
        only_in_b_label="In B only",
        explain=lambda k, side: "timing" if k == "late" else "",
    )
    assert {d.key for d in r.explained} == {"late"}
    assert {d.key for d in r.unexplained} == {"b", "ghost"}
    assert r.result is IPEResult.EXCEPTION


def test_reconcile_keys_flags_duplicates() -> None:
    r = reconcile_keys(check_id="T", population="p", description="d", source_a="A",
                       keys_a=["a", "a"], source_b="B", keys_b=["a"],
                       only_in_a_label="x", only_in_b_label="y")
    assert r.result is IPEResult.EXCEPTION
    assert r.unexplained[0].side == "Duplicate key in A"


def test_compare_fields_reports_disagreements() -> None:
    r = compare_fields(check_id="T", population="p", description="d", source_a="A",
                       records_a={"u1": {"c": 1}, "u2": {"c": 2}}, source_b="B",
                       records_b={"u1": {"c": 1}, "u2": {"c": 3}}, fields=[("c", "c")])
    assert r.result is IPEResult.EXCEPTION
    assert r.matched == 1
    assert r.unexplained[0].key == "u2"


def test_foot_total() -> None:
    ok = foot_total(check_id="T", population="p", description="d", source_a="hdr",
                    reported_total=5, source_b="lines", detail_count=5, key="R1")
    bad = foot_total(check_id="T", population="p", description="d", source_a="hdr",
                     reported_total=5, source_b="lines", detail_count=4, key="R1")
    assert ok.result is IPEResult.PASS
    assert bad.result is IPEResult.EXCEPTION
