"""IPE (information produced by the entity) records.

An EvidenceRecord documents one extraction: what was asked of which system,
when, by whom, how many records came back, and the SHA-256 of the raw bytes
saved to disk before any parsing. An IPECheckResult documents one test of the
completeness or accuracy of a population built from that evidence.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Any, Generic, TypeVar

T = TypeVar("T")


@dataclass
class EvidenceRecord:
    evidence_id: str
    source_system: str
    adapter: str
    call: str
    parameters: dict[str, Any]
    started_at: datetime
    completed_at: datetime
    record_count: int
    raw_path: str  # relative to the run directory, forward slashes
    sha256: str
    size_bytes: int
    mode: str  # "live" or "demo"
    source_as_of: datetime | None = None
    caller_identity: str | None = None
    provided_by: str | None = None
    notes: str = ""
    controls: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "evidence_id": self.evidence_id,
            "source_system": self.source_system,
            "adapter": self.adapter,
            "call": self.call,
            "parameters": self.parameters,
            "started_at_utc": self.started_at.isoformat(),
            "completed_at_utc": self.completed_at.isoformat(),
            "source_as_of_utc": self.source_as_of.isoformat() if self.source_as_of else None,
            "record_count": self.record_count,
            "raw_path": self.raw_path,
            "sha256": self.sha256,
            "size_bytes": self.size_bytes,
            "mode": self.mode,
            "caller_identity": self.caller_identity,
            "provided_by": self.provided_by,
            "notes": self.notes,
            "controls": sorted(self.controls),
        }


@dataclass(frozen=True)
class Sourced(Generic[T]):
    """A parsed value together with the evidence it was parsed from."""

    value: T
    evidence: EvidenceRecord


class CheckType(StrEnum):
    COMPLETENESS = "Completeness"
    ACCURACY = "Accuracy"
    INTEGRITY = "Integrity"


class IPEResult(StrEnum):
    PASS = "Pass"
    EXCEPTION = "IPE Exception"


@dataclass(frozen=True)
class Difference:
    key: str
    side: str  # e.g. "In system, not in review listing"
    detail: str
    explanation: str = ""  # empty means unexplained

    @property
    def explained(self) -> bool:
        return bool(self.explanation)


@dataclass
class IPECheckResult:
    check_id: str
    population: str
    check_type: CheckType
    description: str
    source_a: str
    source_b: str
    count_a: int
    count_b: int
    matched: int
    differences: list[Difference] = field(default_factory=list)
    evidence_refs: list[str] = field(default_factory=list)
    alternative_procedures: list[str] = field(default_factory=list)

    @property
    def explained(self) -> list[Difference]:
        return [d for d in self.differences if d.explained]

    @property
    def unexplained(self) -> list[Difference]:
        return [d for d in self.differences if not d.explained]

    @property
    def result(self) -> IPEResult:
        return IPEResult.EXCEPTION if self.unexplained else IPEResult.PASS
