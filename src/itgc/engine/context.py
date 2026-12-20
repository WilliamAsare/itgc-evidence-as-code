"""Per-run context handed to every control."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime

from itgc.config import RunConfig
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.models import RunOptions
from itgc.frameworks import Frameworks, load_frameworks
from itgc.ipe.evidence_store import EvidenceStore


@dataclass
class RunContext:
    run_id: str
    mode: str  # "live" or "demo"
    config: RunConfig
    options: RunOptions
    store: EvidenceStore
    calendar: BusinessCalendar
    started_at: datetime
    frameworks: Frameworks = field(default_factory=load_frameworks)
