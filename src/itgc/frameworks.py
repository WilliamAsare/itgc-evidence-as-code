"""Framework mappings (COBIT 2019, NIST SP 800-53 Rev. 5, ...) loaded from data files.

Mappings live in YAML files, not in code: the built-in files are in itgc/data/frameworks, and
a run config can add its own under framework_mappings. Each file names the framework, lists
the items it references (catalog) and maps control IDs to them.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, model_validator


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class MappingEntry(_Strict):
    id: str
    strength: Literal["Direct", "Partial"]
    rationale: str


class FrameworkFile(_Strict):
    framework: str
    short_name: str
    publisher: str
    version: str
    reference: str
    level: str
    catalog: dict[str, str]
    mappings: dict[str, list[MappingEntry]]

    @model_validator(mode="after")
    def _known_items(self) -> FrameworkFile:
        for cid, entries in self.mappings.items():
            ids = [e.id for e in entries]
            unknown = [i for i in ids if i not in self.catalog]
            if unknown:
                raise ValueError(f"{cid} maps to {', '.join(unknown)}, not in the "
                                 f"{self.framework} catalog")
            if len(set(ids)) != len(ids):
                raise ValueError(f"{cid} lists the same {self.framework} item twice")
        return self


@dataclass(frozen=True)
class Mapping:
    """One control-to-framework link, ready to print."""

    framework: str
    short_name: str
    item_id: str
    title: str
    strength: str
    rationale: str


@dataclass(frozen=True)
class LoadedFramework:
    spec: FrameworkFile
    source: str  # file name (built-in) or path (from the config)
    sha256: str


@dataclass(frozen=True)
class Frameworks:
    loaded: tuple[LoadedFramework, ...]

    def for_control(self, control_id: str) -> list[Mapping]:
        return [Mapping(f.spec.framework, f.spec.short_name, e.id, f.spec.catalog[e.id],
                        e.strength, e.rationale)
                for f in self.loaded for e in f.spec.mappings.get(control_id, [])]

    def unmapped(self, control_ids: list[str]) -> dict[str, list[str]]:
        """Framework -> controls it does not map (empty when every control is mapped)."""
        out = {f.spec.framework: [c for c in control_ids if c not in f.spec.mappings]
               for f in self.loaded}
        return {k: v for k, v in out.items() if v}

    def unknown_controls(self, control_ids: list[str]) -> dict[str, list[str]]:
        """Framework -> mapped control IDs that are not registered controls."""
        known = set(control_ids)
        out = {f.spec.framework: sorted(set(f.spec.mappings) - known) for f in self.loaded}
        return {k: v for k, v in out.items() if v}

    def manifest(self) -> list[dict[str, str]]:
        return [{"framework": f.spec.framework, "version": f.spec.version,
                 "source": f.source, "sha256": f.sha256} for f in self.loaded]


def _parse(raw: bytes, source: str) -> LoadedFramework:
    try:
        spec = FrameworkFile.model_validate(yaml.safe_load(raw))
    except ValueError as exc:
        raise ValueError(f"framework mapping file {source}: {exc}") from exc
    return LoadedFramework(spec, source, hashlib.sha256(raw).hexdigest())


@cache
def builtin_frameworks() -> tuple[LoadedFramework, ...]:
    folder = resources.files("itgc.data").joinpath("frameworks")
    files = sorted((f for f in folder.iterdir() if f.name.endswith(".yaml")),
                   key=lambda f: f.name)
    return tuple(_parse(f.read_bytes(), f.name) for f in files)


def load_frameworks(extra: list[Path] | None = None) -> Frameworks:
    """Built-in frameworks plus any files named in the run config."""
    loaded = list(builtin_frameworks())
    for path in extra or []:
        lf = _parse(path.read_bytes(), str(path))
        if any(x.spec.framework == lf.spec.framework for x in loaded):
            raise ValueError(f"framework {lf.spec.framework!r} is defined twice ({path})")
        loaded.append(lf)
    return Frameworks(tuple(loaded))
