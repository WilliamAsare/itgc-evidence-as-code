"""Engine data model shared by every control."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any


class Result(StrEnum):
    PASS = "Pass"
    EXCEPTION = "Exception"
    NA = "N/A"


class Conclusion(StrEnum):
    EFFECTIVE = "Effective"
    EXCEPTIONS = "Exceptions noted: deficiency evaluation required"
    NOT_CONCLUDED_IPE = "Not concluded: IPE exception unresolved"


@dataclass(frozen=True)
class Table:
    """A titled grid a control hands to the workpaper writer."""

    title: str
    columns: list[str]
    rows: list[list[Any]]
    evidence_ids: list[str] = field(default_factory=list)
    note: str = ""


@dataclass(frozen=True)
class Occurrence:
    """One item in the population that is sampled (a review, a termination, a merge)."""

    key: str
    label: str
    fields: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class AttributeResult:
    attribute_id: str
    result: Result
    comment: str
    sub_item: str = ""  # e.g. the principal tested within a review occurrence
    evidence_refs: tuple[str, ...] = ()


@dataclass
class ItemTest:
    occurrence: Occurrence
    results: list[AttributeResult]
    in_sample: bool
    attributes_tested: list[str]

    def summary(self, attribute_id: str) -> Result | None:
        rs = [r.result for r in self.results if r.attribute_id == attribute_id]
        if attribute_id not in self.attributes_tested:
            return None
        if Result.EXCEPTION in rs:
            return Result.EXCEPTION
        if Result.PASS in rs:
            return Result.PASS
        return Result.NA


@dataclass(frozen=True)
class Deviation:
    deviation_id: str
    control_id: str
    attribute_id: str
    attribute_name: str
    occurrence_key: str
    sub_item: str
    condition: str
    criteria: str
    effect: str
    evidence_refs: tuple[str, ...]
    in_sample: bool


@dataclass(frozen=True)
class SampleItem:
    draw_order: int
    occurrence: Occurrence


@dataclass(frozen=True)
class Sample:
    population_size: int
    required_size: int
    method: str
    seed_material: str | None
    selected_at: datetime
    items: list[SampleItem]

    @property
    def keys(self) -> set[str]:
        return {i.occurrence.key for i in self.items}


@dataclass
class RunOptions:
    full_population: bool = False
    strict_ipe: bool = False
