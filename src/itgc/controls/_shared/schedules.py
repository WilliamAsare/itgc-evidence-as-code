"""AWS cron schedule expressions: when a schedule was due to run.

Used to reconcile what ran (backup jobs, scheduled executions) to what was scheduled,
so a run that never started is part of the population instead of silently missing.
Supports the six-field AWS form cron(minutes hours day-of-month month day-of-week year)
with *, ?, lists, ranges, steps and names. L, W and # are rejected rather than guessed.
"""

from __future__ import annotations

import re
from datetime import UTC, date, datetime, time, timedelta
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

_MONTHS = {m: i for i, m in enumerate(
    ["JAN", "FEB", "MAR", "APR", "MAY", "JUN", "JUL", "AUG", "SEP", "OCT", "NOV", "DEC"], 1)}
_DAYS = {d: i for i, d in enumerate(["SUN", "MON", "TUE", "WED", "THU", "FRI", "SAT"], 1)}
_CRON = re.compile(r"^\s*cron\((.*)\)\s*$", re.IGNORECASE)


class UnsupportedSchedule(ValueError):
    pass


def _value(token: str, names: dict[str, int]) -> int:
    t = token.upper()
    if t in names:
        return names[t]
    if not t.isdigit():
        raise UnsupportedSchedule(f"unsupported cron token {token!r}")
    return int(t)


def _field(text: str, lo: int, hi: int, names: dict[str, int] | None = None) -> set[int] | None:
    """Allowed values; None for '?' (no constraint from this field)."""
    names = names or {}
    if text == "?":
        return None
    out: set[int] = set()
    for part in text.split(","):
        step = 1
        if "/" in part:
            part, s = part.split("/", 1)
            step = int(s)
        if part == "*":
            a, b = lo, hi
        elif "-" in part:
            x, y = part.split("-", 1)
            a, b = _value(x, names), _value(y, names)
        else:
            a = _value(part, names)
            b = hi if step > 1 else a
        if not (lo <= a <= hi and lo <= b <= hi) or a > b or step < 1:
            raise UnsupportedSchedule(f"cron field {text!r} out of range {lo}-{hi}")
        out.update(range(a, b + 1, step))
    return out


def _zone(name: str) -> ZoneInfo | None:
    if name.upper() in ("UTC", "ETC/UTC", "GMT"):
        return None
    try:
        return ZoneInfo(name)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise UnsupportedSchedule(f"unknown schedule timezone {name!r}") from exc


def cron_times(expression: str, start: datetime, end: datetime,
               timezone: str = "Etc/UTC") -> list[datetime]:
    """Every time (UTC) in [start, end] at which the cron expression was due."""
    m = _CRON.match(expression)
    if not m:
        raise UnsupportedSchedule(f"not a cron expression: {expression!r}")
    parts = m.group(1).split()
    if len(parts) != 6:
        raise UnsupportedSchedule(f"cron expression needs 6 fields: {expression!r}")
    minutes = _field(parts[0], 0, 59) or set(range(60))
    hours = _field(parts[1], 0, 23) or set(range(24))
    dom = _field(parts[2], 1, 31)
    months = _field(parts[3], 1, 12, _MONTHS) or set(range(1, 13))
    dow = _field(parts[4], 1, 7, _DAYS)
    years = _field(parts[5], 1970, 2199)
    tz = _zone(timezone)
    out: list[datetime] = []
    local_start = (start.astimezone(tz) if tz else start.astimezone(UTC)).date()
    local_end = (end.astimezone(tz) if tz else end.astimezone(UTC)).date()
    d: date = local_start - timedelta(days=1)
    while d <= local_end + timedelta(days=1):
        aws_dow = d.isoweekday() % 7 + 1  # SUN=1 ... SAT=7
        if (d.month in months and (years is None or d.year in years)
                and (dom is None or d.day in dom) and (dow is None or aws_dow in dow)):
            for h in sorted(hours):
                for mi in sorted(minutes):
                    local = datetime.combine(d, time(h, mi), tzinfo=tz or UTC)
                    t = local.astimezone(UTC)
                    if start <= t <= end:
                        out.append(t)
        d += timedelta(days=1)
    return out
