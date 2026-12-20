"""Workpaper look and feel: restrained, print-ready, Big 4 style."""

from __future__ import annotations

from openpyxl.styles import Alignment, Border, Font, PatternFill, Side

FONT = "Arial"
NAVY = "1F3864"

TITLE = Font(name=FONT, size=12, bold=True, color=NAVY)
SECTION = Font(name=FONT, size=10, bold=True, color=NAVY)
LABEL = Font(name=FONT, size=9, bold=True)
BODY = Font(name=FONT, size=9)
NOTE = Font(name=FONT, size=8, italic=True, color="595959")
HEADER = Font(name=FONT, size=9, bold=True, color="FFFFFF")
DEMO = Font(name=FONT, size=9, bold=True, color="C00000")
CONCLUSION = Font(name=FONT, size=10, bold=True)

HEADER_FILL = PatternFill("solid", fgColor=NAVY)
LABEL_FILL = PatternFill("solid", fgColor="D9E1F2")
PASS_FILL = PatternFill("solid", fgColor="E2EFDA")
EXC_FILL = PatternFill("solid", fgColor="FCE4D6")
NA_FILL = PatternFill("solid", fgColor="EDEDED")
SIGN_FILL = PatternFill("solid", fgColor="FFF2CC")

_thin = Side(style="thin", color="BFBFBF")
BOX = Border(left=_thin, right=_thin, top=_thin, bottom=_thin)

WRAP = Alignment(wrap_text=True, vertical="top")
TOP = Alignment(vertical="top")
CENTER = Alignment(horizontal="center", vertical="top", wrap_text=True)

DATE_FMT = "yyyy-mm-dd"
DATETIME_FMT = "yyyy-mm-dd hh:mm:ss"

TICK_PASS = "✓"
TICK_EXC = "X"
TICK_NA = "N/A"

TICKMARK_LEGEND = [
    (TICK_PASS, "Attribute tested without exception"),
    (TICK_EXC, "Exception noted; see Exceptions tab"),
    (TICK_NA, "Not applicable to this item (reason documented)"),
    ("E-nnn", "Evidence reference; see IPE Validation evidence register and run_manifest.json"),
]
