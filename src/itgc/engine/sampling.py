"""Sample selection.

Selection is random without replacement and fully reproducible: the population
is sorted by key, then drawn with Python's Mersenne Twister seeded with
"<run seed>:<control id>". Seeding per control means adding or removing one
control never changes another control's sample. The seed material is printed
in every workpaper so a reviewer can reperform the selection.
"""

from __future__ import annotations

import random
from collections.abc import Sequence
from datetime import UTC, datetime

from itgc.engine.models import Occurrence, Sample, SampleItem

METHOD_RANDOM = (
    "Random selection without replacement (Python random.Random, Mersenne Twister) "
    "seeded with the seed material shown; population sorted by key before selection."
)


def seed_material(seed: int, control_id: str) -> str:
    return f"{seed}:{control_id}"


def select_sample(
    occurrences: Sequence[Occurrence],
    *,
    required_size: int,
    seed: int,
    control_id: str,
    tested_in_full: bool = False,
) -> Sample:
    population = sorted(occurrences, key=lambda o: o.key)
    now = datetime.now(UTC)
    n = len(population)
    if tested_in_full:
        return Sample(
            population_size=n,
            required_size=n,
            method="Not sampled: the whole population is tested (tested in full).",
            seed_material=None,
            selected_at=now,
            items=[SampleItem(i + 1, o) for i, o in enumerate(population)],
        )
    if n <= required_size:
        return Sample(
            population_size=n,
            required_size=required_size,
            method=(
                f"All {n} items selected: population does not exceed the required "
                f"sample size of {required_size}."
            ),
            seed_material=None,
            selected_at=now,
            items=[SampleItem(i + 1, o) for i, o in enumerate(population)],
        )
    material = seed_material(seed, control_id)
    rng = random.Random(material)
    picks = rng.sample(range(n), required_size)
    return Sample(
        population_size=n,
        required_size=required_size,
        method=METHOD_RANDOM,
        seed_material=material,
        selected_at=now,
        items=[SampleItem(i + 1, population[idx]) for i, idx in enumerate(picks)],
    )
