"""Reusable reconciliation primitives.

Controls compose these into their own IPE checks. Each primitive returns an
IPECheckResult; a control can then attach explanations to differences that
have a documented, verifiable reason (for example a timing difference).
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable, Iterable, Mapping
from typing import Any

from itgc.ipe.models import CheckType, Difference, IPECheckResult

Explainer = Callable[[str, str], str]
"""(key, side) -> explanation, or "" if the difference is not explained."""


def _no_explanation(_key: str, _side: str) -> str:
    return ""


def reconcile_keys(
    *,
    check_id: str,
    population: str,
    description: str,
    source_a: str,
    keys_a: Iterable[str],
    source_b: str,
    keys_b: Iterable[str],
    only_in_a_label: str,
    only_in_b_label: str,
    explain: Explainer = _no_explanation,
    detail: Callable[[str, str], str] | None = None,
    evidence_refs: list[str] | None = None,
    alternative_procedures: list[str] | None = None,
) -> IPECheckResult:
    """Completeness: two independent sources should list the same keys."""
    list_a, list_b = list(keys_a), list(keys_b)
    set_a, set_b = set(list_a), set(list_b)
    diffs: list[Difference] = []
    for side_label, keys in (
        (only_in_a_label, sorted(set_a - set_b)),
        (only_in_b_label, sorted(set_b - set_a)),
    ):
        for k in keys:
            diffs.append(
                Difference(
                    key=k,
                    side=side_label,
                    detail=detail(k, side_label) if detail else "",
                    explanation=explain(k, side_label),
                )
            )
    for label, lst in ((source_a, list_a), (source_b, list_b)):
        for k, n in Counter(lst).items():
            if n > 1:
                diffs.append(
                    Difference(key=k, side=f"Duplicate key in {label}", detail=f"{n} rows")
                )
    return IPECheckResult(
        check_id=check_id,
        population=population,
        check_type=CheckType.COMPLETENESS,
        description=description,
        source_a=source_a,
        source_b=source_b,
        count_a=len(list_a),
        count_b=len(list_b),
        matched=len(set_a & set_b),
        differences=diffs,
        evidence_refs=evidence_refs or [],
        alternative_procedures=alternative_procedures or [],
    )


def compare_fields(
    *,
    check_id: str,
    population: str,
    description: str,
    source_a: str,
    records_a: Mapping[str, Mapping[str, Any]],
    source_b: str,
    records_b: Mapping[str, Mapping[str, Any]],
    fields: list[tuple[str, str]],
    equal: Callable[[str, Any, Any], bool] | None = None,
    evidence_refs: list[str] | None = None,
    alternative_procedures: list[str] | None = None,
) -> IPECheckResult:
    """Accuracy: for keys present in both sources, named fields must agree."""
    eq = equal or (lambda _f, a, b: a == b)
    common = sorted(set(records_a) & set(records_b))
    diffs: list[Difference] = []
    for k in common:
        for fa, fb in fields:
            va, vb = records_a[k].get(fa), records_b[k].get(fb)
            if not eq(fa, va, vb):
                diffs.append(
                    Difference(
                        key=k,
                        side=f"{fa} disagrees",
                        detail=f"{source_a}: {va!s} | {source_b}: {vb!s}",
                    )
                )
    return IPECheckResult(
        check_id=check_id,
        population=population,
        check_type=CheckType.ACCURACY,
        description=description,
        source_a=source_a,
        source_b=source_b,
        count_a=len(common),
        count_b=len(common),
        matched=len(common) - len({d.key for d in diffs}),
        differences=diffs,
        evidence_refs=evidence_refs or [],
        alternative_procedures=alternative_procedures or [],
    )


def foot_total(
    *,
    check_id: str,
    population: str,
    description: str,
    source_a: str,
    reported_total: int,
    source_b: str,
    detail_count: int,
    key: str,
    evidence_refs: list[str] | None = None,
    alternative_procedures: list[str] | None = None,
) -> IPECheckResult:
    """Integrity: a report's stated total agrees to its detail rows."""
    diffs = []
    if reported_total != detail_count:
        diffs.append(
            Difference(
                key=key,
                side="Reported total does not agree to detail",
                detail=f"reported {reported_total}, detail rows {detail_count}",
            )
        )
    return IPECheckResult(
        check_id=check_id,
        population=population,
        check_type=CheckType.INTEGRITY,
        description=description,
        source_a=source_a,
        source_b=source_b,
        count_a=reported_total,
        count_b=detail_count,
        matched=min(reported_total, detail_count),
        differences=diffs,
        evidence_refs=evidence_refs or [],
        alternative_procedures=alternative_procedures or [],
    )
