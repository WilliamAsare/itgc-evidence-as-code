"""Control registry with package autodiscovery.

Adding a control means adding a package under itgc.controls that contains
definition.yaml and a control.py with a @register_control class. The engine
needs no change.
"""

from __future__ import annotations

import importlib
import inspect
import pkgutil
from pathlib import Path
from typing import Any, TypeVar

from itgc.controls.base import Control, ControlDefinition

_REGISTRY: dict[str, type[Control[Any]]] = {}

C = TypeVar("C", bound=type[Control[Any]])


def register_control(cls: C) -> C:
    module_dir = Path(inspect.getfile(cls)).parent
    definition = ControlDefinition.from_yaml(module_dir / "definition.yaml")
    cls.definition = definition
    cid = definition.control_id
    existing = _REGISTRY.get(cid)
    if existing is not None and existing is not cls:
        raise ValueError(f"control {cid} registered twice ({existing.__name__}, {cls.__name__})")
    _REGISTRY[cid] = cls
    return cls


def discover() -> dict[str, type[Control[Any]]]:
    import itgc.controls as pkg

    for info in pkgutil.iter_modules(pkg.__path__):
        if info.ispkg and not info.name.startswith("_"):
            importlib.import_module(f"{pkg.__name__}.{info.name}.control")
    return dict(sorted(_REGISTRY.items()))


def get(control_id: str) -> type[Control[Any]]:
    controls = discover()
    try:
        return controls[control_id.upper()]
    except KeyError as exc:
        raise KeyError(
            f"unknown control {control_id!r}; available: {', '.join(controls)}"
        ) from exc
