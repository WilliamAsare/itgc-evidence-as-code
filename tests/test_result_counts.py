"""Item-level and attribute-level results agree in every output, and the deficiency listing
leaves the severity evaluation to the auditor."""

from __future__ import annotations

from functools import cache
from pathlib import Path
from typing import Any

import openpyxl
import pytest
from typer.testing import CliRunner

from itgc.cli import app
from itgc.engine import registry
from itgc.engine.runner import COUNT_LABELS, RunResult
from itgc.workpaper.rollup import AUDITOR_COLUMNS, CLASSIFICATIONS, LISTING_COLUMNS, SEVERITY_NOTE

LABELS = [
    "Items tested",
    "Items with exceptions (in sample)",
    "Attribute deviations (in sample)",
    "Items with exceptions (outside sample)",
    "Attribute deviations (outside sample)",
]
CONTROL_IDS = sorted(registry.discover())


@cache
def _load(path: Path) -> openpyxl.Workbook:
    """Workbooks are only read here, so each is loaded once."""
    return openpyxl.load_workbook(path)


@pytest.fixture(params=["demo_run", "demo_run_full"])
def any_run(request: pytest.FixtureRequest) -> RunResult:
    run: RunResult = request.getfixturevalue(request.param)
    return run


def _control(run: RunResult, control_id: str) -> Any:
    return next(c for c in run.controls if c.control_id == control_id)


def _expected(cr: Any) -> list[int | str]:
    """The five figures, recounted from the deviations rather than read from cr.counts."""
    inside = [d for d in cr.deviations if d.in_sample]
    outside = [d for d in cr.deviations if not d.in_sample]
    out: list[int | str] = [len(cr.sample.items), len({d.occurrence_key for d in inside}),
                            len(inside)]
    if cr.full_population_performed:
        return [*out, len({d.occurrence_key for d in outside}), len(outside)]
    return [*out, "Not evaluated", "Not evaluated"]


def _table(ws: Any, first_header: str) -> tuple[int, list[str], list[tuple[Any, ...]]]:
    """(header row number, headers, rows) of the table whose first header is given."""
    rows = list(ws.iter_rows(values_only=True))
    top = next(i for i, r in enumerate(rows) if r[0] == first_header)
    body = []
    for r in rows[top + 1:]:
        if r[0] is None:
            break
        body.append(r)
    return top + 1, [h for h in rows[top] if h is not None], body


@pytest.mark.parametrize("control_id", CONTROL_IDS)
def test_items_with_exceptions_never_exceed_items_tested(any_run: RunResult,
                                                         control_id: str) -> None:
    cr = _control(any_run, control_id)
    c = cr.counts
    assert c.items_tested == len(cr.sample.items) > 0
    assert c.items_with_exceptions <= c.items_tested
    assert c.items_with_exceptions <= c.attribute_deviations
    if cr.full_population_performed:
        assert c.outside_items_with_exceptions <= len(cr.outside_tests)
        assert c.outside_items_with_exceptions <= c.outside_attribute_deviations
    else:
        assert c.outside_items_with_exceptions is c.outside_attribute_deviations is None


def test_labels_are_the_agreed_wording() -> None:
    assert COUNT_LABELS == LABELS


@pytest.mark.parametrize("control_id", CONTROL_IDS)
def test_workpaper_tabs_report_the_five_figures(any_run: RunResult, control_id: str) -> None:
    cr = _control(any_run, control_id)
    wb = _load(any_run.outputs[control_id])
    for tab in ("Summary", "Test Results", "Exceptions"):
        found = [(r[0], r[1]) for r in wb[tab].iter_rows(values_only=True) if r[0] in LABELS]
        assert found == list(zip(LABELS, _expected(cr), strict=True)), tab


def test_rollup_and_markdown_report_the_five_figures(any_run: RunResult) -> None:
    ws = _load(any_run.outputs["ROLLUP"])["Control Summary"]
    _, headers, rows = _table(ws, "Control")
    first = headers.index(LABELS[0])
    assert headers[first:first + 5] == LABELS
    assert {r[0]: list(r[first:first + 5]) for r in rows} == {
        cr.control_id: _expected(cr) for cr in any_run.controls}

    md = any_run.outputs["SUMMARY"].read_text(encoding="utf-8").splitlines()
    table = [[c.strip() for c in ln.strip("|").split("|")] for ln in md if ln.startswith("| ")]
    assert table[0][3:8] == LABELS
    assert {r[0]: r[3:8] for r in table[1:]} == {
        cr.control_id: [str(v).replace("Not evaluated", "not evaluated") for v in _expected(cr)]
        for cr in any_run.controls}


def test_cli_table_fits_80_columns(tmp_path: Path, demo_run_full: RunResult) -> None:
    res = CliRunner().invoke(app, ["run", "--demo", "--full-population", "--out", str(tmp_path)],
                             env={"COLUMNS": "80"})
    assert res.exit_code == 0, res.output
    table = res.output.split("Run directory")[0]
    assert "…" not in table and "..." not in table
    rows = {ln.split()[0]: ln.split() for ln in table.splitlines()
            if ln.split() and ln.split()[0] in CONTROL_IDS}
    assert {k: v[2:7] for k, v in rows.items()} == {
        cr.control_id: [str(v) for v in _expected(cr)] for cr in demo_run_full.controls}
    assert " ".join(rows["AC-06"][7:]) == "Effective"
    assert " ".join(rows["AC-01"][7:]) == "Not concluded"


def test_deficiency_listing_leaves_severity_to_the_auditor(demo_run_full: RunResult) -> None:
    ws = _load(demo_run_full.outputs["ROLLUP"])["Deficiency Listing"]
    top, headers, rows = _table(ws, "Control")
    assert headers == [*LISTING_COLUMNS, *AUDITOR_COLUMNS]
    assert AUDITOR_COLUMNS == [
        "Deficiency classification", "Compensating controls identified",
        "Financial statement accounts and assertions affected",
        "Likelihood and magnitude assessment", "Remediation status and date",
        "Auditor conclusion and initials"]
    # One row per IPE exception and attribute deviation, all with blank auditor columns.
    assert len(rows) == sum(len(cr.ipe_exceptions) + len(cr.deviations)
                            for cr in demo_run_full.controls)
    n = len(LISTING_COLUMNS)
    assert all(v is None for r in rows for v in r[n:])
    # The note is above the table, and the columns are labelled as the auditor's.
    above = [c for r in ws.iter_rows(max_row=top - 1, values_only=True) for c in r if c]
    assert SEVERITY_NOTE in above and "AUDITOR TO COMPLETE" in above
    assert "auditor judgment" in SEVERITY_NOTE and "not determined by this tool" in SEVERITY_NOTE

    [dropdown] = ws.data_validations.dataValidation
    assert dropdown.type == "list" and not dropdown.showDropDown  # True would hide the arrow
    assert dropdown.formula1 == '"' + ",".join(CLASSIFICATIONS) + '"'
    assert CLASSIFICATIONS == ["Control deficiency", "Significant deficiency",
                               "Material weakness"]
    col = openpyxl.utils.get_column_letter(n + 1)
    assert str(dropdown.sqref) == f"{col}{top + 1}:{col}{top + len(rows)}"


def test_no_output_suggests_a_severity(demo_run_full: RunResult) -> None:
    """Outside the dropdown itself, no workbook cell names a severity."""
    for path in demo_run_full.outputs.values():
        if path.suffix != ".xlsx":
            continue
        for ws in _load(path):
            for row in ws.iter_rows(values_only=True):
                for v in row:
                    text = str(v or "").lower()
                    assert "material weakness" not in text, (path.name, ws.title, v)
                    assert "significant deficiency" not in text, (path.name, ws.title, v)
