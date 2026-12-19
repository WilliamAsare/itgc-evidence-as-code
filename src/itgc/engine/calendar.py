"""Business-day arithmetic for SLA attributes, with a configurable holiday list."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import date, timedelta


class BusinessCalendar:
    def __init__(self, holidays: Iterable[date] = ()) -> None:
        self.holidays = frozenset(holidays)

    def is_business_day(self, d: date) -> bool:
        return d.weekday() < 5 and d not in self.holidays

    def business_days_between(self, start: date, end: date) -> int:
        """Business days elapsed after `start` up to and including `end`.

        Same day is 0. Friday to Monday is 1. Negative if `end` precedes `start`.
        """
        if end < start:
            return -self.business_days_between(end, start)
        n, d = 0, start
        while d < end:
            d += timedelta(days=1)
            if self.is_business_day(d):
                n += 1
        return n
