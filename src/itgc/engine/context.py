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
    data_as_of: datetime | None = None
    """Demo only: when the bundled data was captured (see as_of)."""

    @property
    def as_of(self) -> datetime:
        """The point in time the evidence describes, used as "now" when testing.

        Live: when the run started (the evidence is extracted then). Demo: when the bundled
        snapshot was taken, so demo results do not drift as real time passes.
        """
        return self.data_as_of or self.started_at
