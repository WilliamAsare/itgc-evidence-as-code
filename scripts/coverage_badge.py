"""Turn a coverage.py JSON report into a shields.io endpoint badge or a Markdown summary.

Used by CI: the badge JSON is published to the badges branch and rendered with
https://img.shields.io/endpoint?url=<raw URL of coverage.json>.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path

# Lower bound of each colour band, highest first.
COLOURS = [(90, "brightgreen"), (80, "green"), (70, "yellowgreen"), (60, "yellow"), (0, "red")]


def percent(report: dict[str, object]) -> float:
    totals = report["totals"]
    assert isinstance(totals, dict)
    return float(totals["percent_covered"])


def endpoint(pct: float) -> dict[str, object]:
    """shields.io endpoint schema. Rounded down, so the badge never overstates coverage."""
    shown = math.floor(pct)
    colour = next(c for floor, c in COLOURS if shown >= floor)
    return {"schemaVersion": 1, "label": "coverage", "message": f"{shown}%", "color": colour}


def summary(report: dict[str, object]) -> str:
    totals = report["totals"]
    assert isinstance(totals, dict)
    return (f"### Coverage: {percent(report):.2f}%\n\n"
            f"{totals['covered_lines']:,} of {totals['num_statements']:,} statements covered "
            f"({totals['missing_lines']:,} not run).\n")


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("report", type=Path, help="coverage.py JSON report")
    mode = ap.add_mutually_exclusive_group(required=True)
    mode.add_argument("--endpoint", action="store_true", help="print shields.io endpoint JSON")
    mode.add_argument("--summary", action="store_true", help="print a Markdown summary")
    args = ap.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    print(json.dumps(endpoint(percent(report))) if args.endpoint else summary(report))


if __name__ == "__main__":
    main()
