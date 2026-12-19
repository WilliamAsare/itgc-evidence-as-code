"""Control plugin interface.

A control is a package under itgc.controls containing definition.yaml (what the
control is, in audit terms) and control.py (how to collect, validate, and test
it). The engine only ever talks to this interface.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path
from typing import TYPE_CHECKING, ClassVar, Generic, Literal, TypeVar

import yaml
from pydantic import BaseModel, ConfigDict, Field

from itgc.config import Frequency
from itgc.engine.models import AttributeResult, Occurrence, Table
from itgc.ipe.models import IPECheckResult

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.engine.context import RunContext


class _Def(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AttributeDef(_Def):
    id: str
    name: str
    description: str
    criteria: str
    procedure: str
    automated: bool = Field(
        True, description="Can be evaluated from system data without auditor judgement"
    )


class IPECheckDef(_Def):
    id: str
    type: Literal["Completeness", "Accuracy", "Integrity"]
    description: str
    alternative_procedures: list[str]


class PopulationDef(_Def):
    description: str
    sources: list[str]
    sampling_unit: str
    scope_exclusions: list[str] = Field(default_factory=list)


class ControlDefinition(_Def):
    control_id: str
    title: str
    domain: str
    objective: str
    risk: str
    frequency: Frequency
    nature: Literal["Manual", "Automated", "IT-dependent manual"]
    control_type: Literal["Preventive", "Detective"]
    key_control: bool
    control_owner: str
    tested_in_full: bool = False
    population: PopulationDef
    test_procedures: list[str]
    attributes: list[AttributeDef]
    ipe_checks: list[IPECheckDef]
    deviation_effect: str
    framework_mappings: dict[str, list[str]] = Field(default_factory=dict)

    def attribute(self, attribute_id: str) -> AttributeDef:
        for a in self.attributes:
            if a.id == attribute_id:
                return a
        raise KeyError(f"{self.control_id} has no attribute {attribute_id}")

    def ipe_check(self, check_id: str) -> IPECheckDef | None:
        """Look up a check; per-instance results use "<id>/<instance>" (e.g. one per review)."""
        base = check_id.split("/", 1)[0]
        return next((c for c in self.ipe_checks if c.id == base), None)

    @classmethod
    def from_yaml(cls, path: Path) -> ControlDefinition:
        return cls.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


P = TypeVar("P")


class Control(ABC, Generic[P]):
    """Base class for every control. P is the control's own populations object."""

    definition: ClassVar[ControlDefinition]
    requires: ClassVar[tuple[str, ...]] = ()
    """Names of SourceBundle fields this control needs (e.g. "identity", "hr")."""

    @abstractmethod
    def collect(self, sources: SourceBundle, ctx: RunContext) -> P:
        """Pull every population through the evidence store."""

    @abstractmethod
    def ipe_checks(self, pops: P, ctx: RunContext) -> list[IPECheckResult]:
        """Reconcile each population to an independent source."""

    @abstractmethod
    def occurrences(self, pops: P, ctx: RunContext) -> list[Occurrence]:
        """The sampling population (control occurrences in the audit period)."""

    @abstractmethod
    def test(
        self, occurrence: Occurrence, pops: P, ctx: RunContext, attributes: list[str]
    ) -> list[AttributeResult]:
        """Evaluate the named attributes for one occurrence."""

    @abstractmethod
    def population_tables(self, pops: P, ctx: RunContext) -> list[Table]:
        """Listings for the Population tab (principals, then occurrences)."""
