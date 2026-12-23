"""Output size limits found on a live run: a root-use deviation listing 854 CloudTrail
events made the one-page Markdown summary 77 KB and a workpaper cell 26,886 characters,
close to the cell length past which Excel reports the workbook as corrupt."""

from __future__ import annotations

from pathlib import Path

import openpyxl

from itgc.workpaper.excel import EXCEL_MAX_CELL, TRUNCATED_NOTE, excel_value
from itgc.workpaper.markdown import SUMMARY_DETAIL_CHARS, _brief

LONG = "Root used on 2026-12-07: 854 event(s), with no entry in the root usage log. " + \
    "Events (UTC): " + ", ".join(f"05:{i % 60:02d} GetCostAndUsage" for i in range(854)) + "."


def test_summary_detail_is_cut_at_a_word_with_a_pointer() -> None:
    b = _brief(LONG, "AC-03 workpaper")
    assert b.startswith("Root used on 2026-12-07: 854 event(s), with no entry")
    assert b.endswith("... (full detail in AC-03 workpaper, Exceptions tab)")
    body = b.removesuffix(" ... (full detail in AC-03 workpaper, Exceptions tab)")
    assert len(body) <= SUMMARY_DETAIL_CHARS and LONG.startswith(body)
    assert not body.endswith((",", " "))


def test_short_summary_detail_is_unchanged() -> None:
    assert _brief("Key 145 days old\n(policy 90).", "X") == "Key 145 days old (policy 90)."


def test_cell_text_is_capped_at_excel_limit(tmp_path: Path) -> None:
    v = excel_value("x" * (EXCEL_MAX_CELL + 5000))
    assert len(v) == EXCEL_MAX_CELL and v.endswith(TRUNCATED_NOTE)
    assert excel_value("x" * EXCEL_MAX_CELL) == "x" * EXCEL_MAX_CELL
    assert len(excel_value(["y" * 20_000, "z" * 20_000])) == EXCEL_MAX_CELL
    wb = openpyxl.Workbook()
    wb.active["A1"] = v
    wb.save(tmp_path / "t.xlsx")
    assert openpyxl.load_workbook(tmp_path / "t.xlsx").active["A1"].value == v
