"""IAM policy analysis shared by access controls."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from itgc.adapters.capabilities import AuthorizationSnapshot, Entitlements


def _as_list(v: Any) -> list[Any]:
    if v is None:
        return []
    return v if isinstance(v, list) else [v]


ADMIN_EQUIVALENT_ACTIONS = {"*", "iam:*"}


def admin_reason(document: dict[str, Any] | None) -> str | None:
    """Why a policy is admin-equivalent, or None.

    Admin-equivalent: an unconditional Allow on Resource "*" of
      * Action "*" (full administrator),
      * Action "iam:*" (can grant itself any permission), or
      * NotAction (allows everything except the listed actions).
    """
    if not document:
        return None
    for st in _as_list(document.get("Statement")):
        if st.get("Effect") != "Allow" or "Condition" in st:
            continue
        if "*" not in _as_list(st.get("Resource")):
            continue
        actions = {str(a).lower() for a in _as_list(st.get("Action"))}
        if "*" in actions:
            return "Action * on Resource *"
        if "iam:*" in actions:
            return "iam:* on Resource * (can self-escalate)"
        if "NotAction" in st:
            return "Allow NotAction on Resource *"
    return None


def grants_full_admin(document: dict[str, Any] | None) -> bool:
    return admin_reason(document) is not None


def _documents(snap: AuthorizationSnapshot, ent: Entitlements) -> Iterable[dict[str, Any] | None]:
    for arn in ent.managed_policy_arns:
        meta = snap.managed_policies.get(arn)
        yield meta.get("document") if meta else None
    yield from ent.inline_policies.values()


def admin_sources(snap: AuthorizationSnapshot, principal_type: str, name: str) -> list[str]:
    """Policies (direct, inline, or group-inherited) that make a principal admin-equivalent."""
    ents = snap.users if principal_type == "user" else snap.roles
    ent = ents.get(name)
    if ent is None:
        return []
    found: list[str] = []
    for arn in ent.managed_policy_arns:
        meta = snap.managed_policies.get(arn)
        if meta and grants_full_admin(meta.get("document")):
            found.append(str(meta["name"]))
    for pname, doc in ent.inline_policies.items():
        if grants_full_admin(doc):
            found.append(f"{pname} (inline)")
    for g in ent.groups:
        gent = snap.groups.get(g)
        if gent is None:
            continue
        for arn in gent.managed_policy_arns:
            meta = snap.managed_policies.get(arn)
            if meta and grants_full_admin(meta.get("document")):
                found.append(f"{meta['name']} (via {g})")
        for pname, doc in gent.inline_policies.items():
            if grants_full_admin(doc):
                found.append(f"{pname} (inline, via {g})")
    return found
