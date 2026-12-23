"""Output size limits found on a live run: a root-use deviation listing 854 CloudTrail
events made a workpaper cell 26,886 characters, close to the cell length past which Excel
reports the workbook as corrupt."""

from __future__ import annotations

from pathlib import Path

import openpyxl

from itgc.workpaper.excel import EXCEL_MAX_CELL, TRUNCATED_NOTE, excel_value


def test_cell_text_is_capped_at_excel_limit(tmp_path: Path) -> None:
    v = excel_value("x" * (EXCEL_MAX_CELL + 5000))
    assert len(v) == EXCEL_MAX_CELL and v.endswith(TRUNCATED_NOTE)
    assert excel_value("x" * EXCEL_MAX_CELL) == "x" * EXCEL_MAX_CELL
    assert len(excel_value(["y" * 20_000, "z" * 20_000])) == EXCEL_MAX_CELL
    wb = openpyxl.Workbook()
    wb.active["A1"] = v
    wb.save(tmp_path / "t.xlsx")
    assert openpyxl.load_workbook(tmp_path / "t.xlsx").active["A1"].value == v
