"""Framework mappings: data files, loader validation, and where mappings appear in outputs."""

from __future__ import annotations

import json
import re
from pathlib import Path

import openpyxl
import pytest
import yaml
from typer.testing import CliRunner

from itgc.cli import app
from itgc.engine import registry
from itgc.engine.runner import RunResult
from itgc.frameworks import builtin_frameworks, load_frameworks

BUILTIN = {"COBIT 2019", "NIST SP 800-53 Rev. 5"}


def spec(**over: object) -> dict[str, object]:
    base: dict[str, object] = {
        "framework": "ISO/IEC 27001:2022", "short_name": "ISO 27001", "publisher": "ISO",
        "version": "2022", "reference": "ISO/IEC 27001:2022 Annex A", "level": "Annex A control",
        "catalog": {"A.5.18": "Access rights"},
        "mappings": {"AC-01": [{"id": "A.5.18", "strength": "Direct", "rationale": "Review."}]}}
    base.update(over)
    return base


def write(tmp_path: Path, data: dict[str, object]) -> Path:
    p = tmp_path / "extra.yaml"
    p.write_text(yaml.safe_dump(data), encoding="utf-8")
    return p


# ---------------------------------------------------------------- built-in data


def test_builtin_frameworks() -> None:
    assert {f.spec.framework for f in builtin_frameworks()} == BUILTIN


def test_every_control_is_mapped_to_every_builtin_framework() -> None:
    controls = list(registry.discover())
    fw = load_frameworks()
    assert fw.unmapped(controls) == {}
    assert fw.unknown_controls(controls) == {}


def test_catalog_has_no_unused_items() -> None:
    for f in builtin_frameworks():
        used = {e.id for es in f.spec.mappings.values() for e in es}
        assert set(f.spec.catalog) == used, f.spec.framework


def test_item_id_formats() -> None:
    pattern = {"COBIT": r"^(EDM|APO|BAI|DSS|MEA)\d\d\.\d\d$",  # e.g. DSS05.04
               "NIST 800-53": r"^[A-Z]{2}-\d{1,2}(\(\d{1,2}\))?$"}  # e.g. AC-6(7)
    for f in builtin_frameworks():
        bad = [i for i in f.spec.catalog if not re.match(pattern[f.spec.short_name], i)]
        assert not bad, (f.spec.framework, bad)


def test_for_control() -> None:
    ms = load_frameworks().for_control("CM-02")
    assert ("NIST SP 800-53 Rev. 5", "AC-5", "Separation of Duties") in {
        (m.framework, m.item_id, m.title) for m in ms}


# ---------------------------------------------------------------------- loader


def test_extra_framework_file(tmp_path: Path) -> None:
    fw = load_frameworks([write(tmp_path, spec())])
    assert [m.item_id for m in fw.for_control("AC-01") if m.short_name == "ISO 27001"] == [
        "A.5.18"]
    assert fw.manifest()[-1]["source"].endswith("extra.yaml")
    assert fw.unmapped(["AC-01", "AC-02"]) == {"ISO/IEC 27001:2022": ["AC-02"]}


@pytest.mark.parametrize(("data", "error"), [
    (spec(mappings={"AC-01": [{"id": "A.9.9", "strength": "Direct", "rationale": "x"}]}),
     "A.9.9, not in the ISO/IEC 27001:2022 catalog"),
    (spec(mappings={"AC-01": [{"id": "A.5.18", "strength": "Direct", "rationale": "x"}] * 2}),
     "same ISO/IEC 27001:2022 item twice"),
    (spec(mappings={"AC-01": [{"id": "A.5.18", "strength": "Strong", "rationale": "x"}]}),
     "strength"),
    (spec(framework="COBIT 2019"), "defined twice"),
    (spec(extra_key=1), "extra_key"),
])
def test_invalid_files(tmp_path: Path, data: dict[str, object], error: str) -> None:
    with pytest.raises(ValueError, match=error):
        load_frameworks([write(tmp_path, data)])


# --------------------------------------------------------------------- outputs


def test_workpaper_summary_lists_mappings(demo_run: RunResult) -> None:
    wb = openpyxl.load_workbook(demo_run.outputs["AC-02"])
    values = [str(c.value) for row in wb["Summary"].iter_rows() for c in row if c.value]
    assert "Framework mappings" in values and "PS-4" in values and "DSS05.04" in values


def test_rollup_framework_sheet_and_deficiency_refs(demo_run: RunResult) -> None:
    wb = openpyxl.load_workbook(demo_run.outputs["ROLLUP"])
    rows = [[c.value for c in r] for r in wb["Framework Mappings"].iter_rows()]
    assert any(r[0] == "SD-02" and r[4] == "BAI07.02" for r in rows)
    listing = [[c.value for c in r] for r in wb["Deficiency Listing"].iter_rows()]
    header = next(r for r in listing if r[0] == "Control")
    col = header.index("Framework references")
    assert any(r[0] == "AC-02" and "NIST 800-53 PS-4" in str(r[col]) for r in listing)


def test_markdown_and_manifest(demo_run: RunResult) -> None:
    md = (demo_run.run_dir / "summary.md").read_text(encoding="utf-8")
    assert ("Framework mappings (COBIT 2019, NIST SP 800-53 Rev. 5) are in "
            "`ITGC_Rollup.xlsx`, Framework Mappings tab.") in md
    manifest = json.loads((demo_run.run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert {m["framework"] for m in manifest["framework_mappings"]} == BUILTIN
    assert all(len(m["sha256"]) == 64 for m in manifest["framework_mappings"])


def test_cli_mappings() -> None:
    out = CliRunner().invoke(app, ["mappings", "--control", "OP-02"], terminal_width=200)
    assert out.exit_code == 0 and "CP-9(1)" in out.output and "DSS04.07" in out.output
