"""IPE checks reused by several controls (each control gives them its own check ID)."""

from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from datetime import date, datetime
from typing import Any

from itgc.adapters.capabilities import (
    AuthorizationSnapshot,
    CredentialReport,
    DirectoryRole,
    DirectoryUser,
    Employee,
    IdentityLink,
)
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.models import CheckType, Difference, IPECheckResult, Sourced

SERVICE_PATH = "/service/"


def iam_users_vs_credential_report(
    check_id: str, description: str,
    users: Sourced[list[DirectoryUser]], creds: Sourced[CredentialReport],
) -> IPECheckResult:
    """Completeness of the IAM user population: ListUsers vs the credential report."""
    by_name = {u.name: u for u in users.value}
    generated = creds.value.generated_at

    def timing(key: str, side: str) -> str:
        u = by_name.get(key)
        if u and side.startswith("In ListUsers") and u.created > generated:
            return (f"Timing: user created {u.created.isoformat()} after the credential report "
                    f"was generated {generated.isoformat()}.")
        return ""

    return reconcile_keys(
        check_id=check_id,
        population="IAM users",
        description=description,
        source_a=f"iam:ListUsers ({users.evidence.evidence_id})",
        keys_a=[u.name for u in users.value],
        source_b=f"Credential report ({creds.evidence.evidence_id}), excluding <root_account>",
        keys_b=list(creds.value.users()),
        only_in_a_label="In ListUsers, not in credential report",
        only_in_b_label="In credential report, not in ListUsers",
        explain=timing,
        evidence_refs=[users.evidence.evidence_id, creds.evidence.evidence_id],
    )


def principals_vs_authorization_details(
    check_id: str, description: str,
    users: Sourced[list[DirectoryUser]], roles: Sourced[list[DirectoryRole]],
    authz: Sourced[AuthorizationSnapshot],
) -> IPECheckResult:
    """Every listed user and role has entitlement detail, and vice versa."""
    snap = authz.value
    return reconcile_keys(
        check_id=check_id,
        population="IAM users and roles",
        description=description,
        source_a=(f"iam:ListUsers + iam:ListRoles ({users.evidence.evidence_id}, "
                  f"{roles.evidence.evidence_id})"),
        keys_a=[f"user:{u.name}" for u in users.value] + [f"role:{r.name}" for r in roles.value],
        source_b=f"iam:GetAccountAuthorizationDetails ({authz.evidence.evidence_id})",
        keys_b=[f"user:{n}" for n in snap.users] + [f"role:{n}" for n in snap.roles],
        only_in_a_label="Listed, no entitlement detail",
        only_in_b_label="Entitlement detail, not listed",
        evidence_refs=[users.evidence.evidence_id, roles.evidence.evidence_id,
                       authz.evidence.evidence_id],
    )


def human_users_mapped(
    check_id: str, description: str,
    users: Sourced[list[DirectoryUser]], idmap: Sourced[list[IdentityLink]],
    roster: Sourced[list[Employee]], explain_historical: Callable[[str], str],
) -> IPECheckResult:
    """Every human IAM user maps to an employee; historical mappings must be explained."""
    employees = {e.emp_id for e in roster.value}
    current = {u.name for u in users.value}
    mapped = [ln.iam_user for ln in idmap.value if ln.iam_user and ln.emp_id in employees]

    def explain(key: str, side: str) -> str:
        if side.startswith("In identity map") and key not in current:
            return explain_historical(key)
        return ""

    return reconcile_keys(
        check_id=check_id,
        population="Human IAM users",
        description=description,
        source_a=(f"IAM users with path other than {SERVICE_PATH} "
                  f"({users.evidence.evidence_id})"),
        keys_a=[u.name for u in users.value if u.path != SERVICE_PATH],
        source_b=(f"Identity correlation register ({idmap.evidence.evidence_id}) "
                  f"joined to HR roster ({roster.evidence.evidence_id})"),
        keys_b=mapped,
        only_in_a_label="IAM user with no employee mapping",
        only_in_b_label="In identity map, not a current IAM user",
        explain=explain,
        evidence_refs=[users.evidence.evidence_id, idmap.evidence.evidence_id,
                       roster.evidence.evidence_id],
    )


def ticket_export_integrity(
    check_id: str, population: str, description: str, export: Sourced[list[Any]],
    id_of: Callable[[Any], str], approver_of: Callable[[Any], str | None],
    approved_at_of: Callable[[Any], datetime | None], start: date, end: date,
    from_key: str = "created_from", to_key: str = "created_to",
) -> IPECheckResult:
    """Integrity of a client ticketing export (change tickets, access requests).

    The report parameters must cover the audit period, IDs must be unique, and an
    approval must have both an approver and a time.
    """
    ev = export.evidence
    rows = export.value
    diffs: list[Difference] = []
    params = ev.parameters or {}
    frm, to = params.get(from_key), params.get(to_key)
    if frm is None or to is None:
        diffs.append(Difference(key="Extract parameters", side="Window not documented",
                                detail=f"{from_key} / {to_key} not provided"))
    else:
        f, t = date.fromisoformat(str(frm)), date.fromisoformat(str(to))
        if f > start or t < end:
            diffs.append(Difference(
                key="Extract parameters", side="Window does not cover the audit period",
                detail=f"extract {f} to {t}; period {start} to {end}"))
    diffs += [Difference(key=k, side="Duplicate ID", detail=f"{n} rows")
              for k, n in Counter(id_of(r).upper() for r in rows).items() if n > 1]
    for r in rows:
        if bool(approver_of(r)) != bool(approved_at_of(r)):
            diffs.append(Difference(key=id_of(r), side="Approval incomplete",
                                    detail="approver without time, or time without approver"))
    bad = {d.key for d in diffs if d.key != "Extract parameters"}
    return IPECheckResult(
        check_id=check_id,
        population=population,
        check_type=CheckType.INTEGRITY,
        description=description,
        source_a=f"Export rows ({ev.evidence_id})",
        source_b=f"Report parameters and field rules ({ev.evidence_id})",
        count_a=len(rows),
        count_b=len(rows),
        matched=len(rows) - len(bad),
        differences=diffs,
        evidence_refs=[ev.evidence_id],
    )


def incident_export_integrity(check_id: str, description: str, export: Sourced[list[Any]],
                              start: date, end: date,
                              alternative_procedures: list[str] | None = None
                              ) -> IPECheckResult:
    """Integrity of a client incident export: the report window covers the audit period,
    IDs are unique, and every resolved incident has a resolution time after it opened."""
    ev = export.evidence
    rows = export.value
    diffs: list[Difference] = []
    params = ev.parameters or {}
    frm, to = params.get("opened_from"), params.get("opened_to")
    if frm is None or to is None:
        diffs.append(Difference("Extract parameters", "Window not documented",
                                "opened_from / opened_to not provided"))
    else:
        f, t = date.fromisoformat(str(frm)), date.fromisoformat(str(to))
        if f > start or t < end:
            diffs.append(Difference("Extract parameters", "Window does not cover the audit period",
                                    f"extract {f} to {t}; period {start} to {end}"))
    diffs += [Difference(k, "Duplicate ID", f"{n} rows")
              for k, n in Counter(r.incident_id.upper() for r in rows).items() if n > 1]
    for r in rows:
        if r.status in ("Resolved", "Closed") and r.resolved_at is None:
            diffs.append(Difference(r.incident_id, "Resolved without a resolution time",
                                    f"status {r.status}"))
        elif r.resolved_at is not None and r.resolved_at < r.opened_at:
            diffs.append(Difference(r.incident_id, "Resolved before it was opened",
                                    f"opened {r.opened_at:%Y-%m-%d %H:%M}, resolved "
                                    f"{r.resolved_at:%Y-%m-%d %H:%M}"))
    bad = {d.key for d in diffs if d.key != "Extract parameters"}
    return IPECheckResult(
        check_id=check_id, population="Incident export", check_type=CheckType.INTEGRITY,
        description=description, source_a=f"Export rows ({ev.evidence_id})",
        source_b=f"Report parameters and field rules ({ev.evidence_id})",
        count_a=len(rows), count_b=len(rows), matched=len(rows) - len(bad), differences=diffs,
        evidence_refs=[ev.evidence_id], alternative_procedures=list(alternative_procedures or []))
