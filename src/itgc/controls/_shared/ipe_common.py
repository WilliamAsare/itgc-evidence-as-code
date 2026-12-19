"""IPE checks reused by several controls (each control gives them its own check ID)."""

from __future__ import annotations

from collections.abc import Callable

from itgc.adapters.capabilities import (
    AuthorizationSnapshot,
    CredentialReport,
    DirectoryRole,
    DirectoryUser,
    Employee,
    IdentityLink,
)
from itgc.ipe.checks import reconcile_keys
from itgc.ipe.models import IPECheckResult, Sourced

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
