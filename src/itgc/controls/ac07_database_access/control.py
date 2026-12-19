"""AC-07 Privileged database access."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from functools import cached_property
from typing import TYPE_CHECKING, Any

from itgc.adapters.capabilities import (
    AuthorizationSnapshot,
    CredentialReport,
    DbAccount,
    DbInstance,
    DirectoryRole,
    DirectoryUser,
    Employee,
    Entitlements,
    IdentityLink,
    PrivilegedGrant,
)
from itgc.controls._shared.iam import _as_list, admin_sources
from itgc.controls._shared.ipe_common import SERVICE_PATH, principals_vs_authorization_details
from itgc.controls.base import Control
from itgc.engine.models import AttributeResult, Occurrence, Result, Table
from itgc.engine.registry import register_control
from itgc.ipe.checks import compare_fields, reconcile_keys
from itgc.ipe.models import IPECheckResult, Sourced

if TYPE_CHECKING:
    from itgc.adapters.sources import SourceBundle
    from itgc.engine.context import RunContext

SQL = "sql"
CONTROL_PLANE = "control plane"
# IAM actions that give write access to data in a database: action -> (kind, label)
DATA_ACTIONS = {
    "rds-data:executestatement": (SQL, "RDS Data API"),
    "rds-data:batchexecutestatement": (SQL, "RDS Data API"),
    "rds-db:connect": (SQL, "IAM database authentication"),
    "rds:modifydbinstance": (CONTROL_PLANE, "Can reset the master password"),
    "rds:modifydbcluster": (CONTROL_PLANE, "Can reset the master password"),
}
WRITE_PRIVILEGES = {"INSERT", "UPDATE", "DELETE", "TRUNCATE", "ALL", "ALL PRIVILEGES",
                    "CREATE", "ALTER", "DROP", "OWNER", "SUPERUSER", "RDS_SUPERUSER"}

DB_USER = "Database user"
IAM_USER = "IAM user"
IAM_ROLE = "IAM role"


def has_write(a: DbAccount) -> bool:
    return any(p.upper() in WRITE_PRIVILEGES or "SUPERUSER" in p.upper() for p in a.privileges)


def audit_logging(inst: DbInstance, params: dict[str, dict[str, str]]) -> tuple[bool, str]:
    """Whether statements on the database are audited, and why."""
    if (inst.activity_stream or "").lower() in ("started", "starting"):
        return True, "Database Activity Streams started"
    engine = inst.engine.lower()
    if "postgres" in engine:
        if "postgresql" not in inst.log_exports:
            return False, "PostgreSQL log not exported to CloudWatch"
        p = params.get(inst.parameter_group or "", {})
        libs = p.get("shared_preload_libraries", "")
        if "pgaudit" not in libs:
            return False, (f"pgaudit not loaded by parameter group {inst.parameter_group} "
                           f"(shared_preload_libraries: {libs or 'none'})")
        classes = {c.strip().lower() for c in p.get("pgaudit.log", "").split(",")}
        if not classes & {"write", "all"}:
            return False, f"pgaudit.log '{p.get('pgaudit.log', '')}' does not include write"
        return True, f"pgaudit ({p['pgaudit.log']}) exported to CloudWatch"
    if "mysql" in engine or "mariadb" in engine:
        if "audit" in inst.log_exports:
            return True, "Audit log exported to CloudWatch"
        return False, "Audit log not exported to CloudWatch"
    return False, f"Audit logging for engine {inst.engine} is not evaluated by this tool"


@dataclass(frozen=True)
class IamPath:
    database: str
    kind: str  # SQL or CONTROL_PLANE
    label: str
    policy: str
    conditional: bool


@dataclass
class Item:
    key: str
    kind: str
    name: str
    paths: list[IamPath] = field(default_factory=list)  # IAM principals
    account: DbAccount | None = None  # database users

    @property
    def databases(self) -> list[str]:
        if self.account:
            return [self.account.database]
        return sorted({p.database for p in self.paths})

    @property
    def sql_databases(self) -> list[str]:
        if self.account:
            return [self.account.database]
        return sorted({p.database for p in self.paths if p.kind == SQL})


def _statements(doc: dict[str, Any] | None) -> Iterator[dict[str, Any]]:
    for st in _as_list((doc or {}).get("Statement")):
        if isinstance(st, dict) and st.get("Effect") == "Allow":
            yield st


def _allows(st: dict[str, Any], action: str) -> bool:
    if "NotAction" in st:
        return not any(fnmatchcase(action, str(a).lower()) for a in _as_list(st["NotAction"]))
    return any(fnmatchcase(action, str(a).lower()) for a in _as_list(st.get("Action")))


def _resource_hits(st: dict[str, Any], action: str, inst: DbInstance) -> bool:
    region_acct = inst.arn.split(":db:")[0]  # arn:aws:rds:<region>:<account>
    candidates = [inst.arn]
    if inst.cluster:
        candidates.append(f"{region_acct}:cluster:{inst.cluster}")
    if action == "rds-db:connect":
        candidates = [region_acct.replace(":rds:", ":rds-db:") + f":dbuser:{inst.resource_id}/x"]
    for r in _as_list(st.get("Resource")):
        pat = str(r)
        if action == "rds-db:connect" and "/" in pat:
            pat = pat.split("/")[0] + "/*"
        if any(fnmatchcase(c, pat) for c in candidates):
            return True
    return False


def _policy_docs(snap: AuthorizationSnapshot, ent: Entitlements
                 ) -> Iterator[tuple[str, dict[str, Any] | None]]:
    def managed(arn: str) -> tuple[str, dict[str, Any] | None]:
        meta = snap.managed_policies.get(arn)
        return (str(meta["name"]) if meta else arn.rsplit("/", 1)[-1],
                meta.get("document") if meta else None)

    for arn in ent.managed_policy_arns:
        yield managed(arn)
    for name, doc in ent.inline_policies.items():
        yield f"{name} (inline)", doc
    for g in ent.groups:
        gent = snap.groups.get(g)
        if gent is None:
            continue
        for arn in gent.managed_policy_arns:
            n, d = managed(arn)
            yield f"{n} (via {g})", d
        for name, doc in gent.inline_policies.items():
            yield f"{name} (inline, via {g})", doc


def iam_paths(snap: AuthorizationSnapshot, ent: Entitlements,
              databases: list[DbInstance]) -> list[IamPath]:
    out: set[IamPath] = set()
    for policy, doc in _policy_docs(snap, ent):
        for st in _statements(doc):
            for action, (kind, label) in DATA_ACTIONS.items():
                if not _allows(st, action):
                    continue
                for inst in databases:
                    if _resource_hits(st, action, inst):
                        out.add(IamPath(inst.identifier, kind, label, policy,
                                        "Condition" in st))
    return sorted(out, key=lambda p: (p.database, p.kind, p.label, p.policy))


@dataclass
class AC07Populations:
    instances: Sourced[list[DbInstance]]
    params: Sourced[dict[str, dict[str, str]]]
    accounts: Sourced[list[DbAccount]]
    users: Sourced[list[DirectoryUser]]
    roles: Sourced[list[DirectoryRole]]
    authz: Sourced[AuthorizationSnapshot]
    creds: Sourced[CredentialReport]
    register: Sourced[list[PrivilegedGrant]]
    roster: Sourced[list[Employee]]
    idmap: Sourced[list[IdentityLink]]
    production_tag: str

    @cached_property
    def production(self) -> list[DbInstance]:
        k, _, v = self.production_tag.partition("=")
        return sorted((i for i in self.instances.value if i.tags.get(k) == v),
                      key=lambda i: i.identifier)

    @cached_property
    def by_db(self) -> dict[str, DbInstance]:
        return {i.identifier: i for i in self.production}

    def logging(self, db: str) -> tuple[bool, str]:
        inst = self.by_db.get(db)
        if inst is None:
            return False, "Database not found in RDS"
        return audit_logging(inst, self.params.value)

    @cached_property
    def items(self) -> list[Item]:
        snap, out = self.authz.value, []
        for a in sorted(self.accounts.value, key=lambda a: a.key):
            if a.database in self.by_db and has_write(a):
                out.append(Item(f"{DB_USER}:{a.key}", DB_USER, a.key, account=a))
        for ptype, kind, ents in (("user", IAM_USER, snap.users), ("role", IAM_ROLE, snap.roles)):
            for name in sorted(ents):
                if admin_sources(snap, ptype, name):
                    continue  # admin-equivalent: AC-03
                paths = iam_paths(snap, ents[name], self.production)
                if paths:
                    out.append(Item(f"{kind}:{name}", kind, name, paths=paths))
        return out

    @cached_property
    def by_key(self) -> dict[str, Item]:
        return {i.key: i for i in self.items}

    def employee(self, email: str | None) -> Employee | None:
        if not email:
            return None
        return next((e for e in self.roster.value if e.email.lower() == email.lower()), None)

    def linked_employee(self, iam_user: str) -> Employee | None:
        emps = {e.emp_id: e for e in self.roster.value}
        return next((emps[ln.emp_id] for ln in self.idmap.value
                     if ln.iam_user == iam_user and ln.emp_id in emps), None)

    def holder_email(self, item: Item) -> str | None:
        if item.account:
            return item.account.owner_email
        if item.kind == IAM_USER:
            emp = self.linked_employee(item.name)
            if emp:
                return emp.email
            ent = self.authz.value.users.get(item.name)
            return ent.tags.get("owner") if ent else None
        return None

    def grant_for(self, item: Item) -> PrivilegedGrant | None:
        if item.account:
            system, ptype = "Database", "db_user"
        else:
            system, ptype = "AWS RDS", "user" if item.kind == IAM_USER else "role"
        return next((g for g in self.register.value
                     if g.system == system and g.principal_type == ptype
                     and g.principal_name.lower() == item.name.lower()), None)


@register_control
class AC07DatabaseAccess(Control[AC07Populations]):
    requires = ("databases", "db_accounts", "identity", "privileged_register", "hr",
                "identity_map")

    # ------------------------------------------------------------------ collect
    def collect(self, sources: SourceBundle, ctx: RunContext) -> AC07Populations:
        assert (sources.databases and sources.db_accounts and sources.identity
                and sources.privileged_register and sources.hr and sources.identity_map)
        dbs, idp = sources.databases, sources.identity
        instances = dbs.instances()
        groups = [i.parameter_group for i in instances.value if i.parameter_group]
        return AC07Populations(
            instances=instances,
            params=dbs.parameters(groups),
            accounts=sources.db_accounts.accounts(),
            users=idp.users(),
            roles=idp.roles(),
            authz=idp.authorization_details(),
            creds=idp.credential_report(),
            register=sources.privileged_register.grants(),
            roster=sources.hr.roster(),
            idmap=sources.identity_map.links(),
            production_tag=ctx.config.aws.production_tag,
        )

    # ---------------------------------------------------------------------- IPE
    def ipe_checks(self, pops: AC07Populations, ctx: RunContext) -> list[IPECheckResult]:
        d = self.definition
        inst_ev, acct_ev = pops.instances.evidence.evidence_id, pops.accounts.evidence.evidence_id
        export_dbs = sorted({a.database for a in pops.accounts.value})
        scope = reconcile_keys(
            check_id="IPE-AC07-01", population="Production databases",
            description=d.ipe_checks[0].description,
            source_a=f"RDS instances tagged {pops.production_tag} ({inst_ev})",
            keys_a=[i.identifier for i in pops.production],
            source_b=f"Databases in the account export ({acct_ev})", keys_b=export_dbs,
            only_in_a_label="Production database not in the export",
            only_in_b_label="In the export, not a production database",
            evidence_refs=[inst_ev, acct_ev])
        masters = reconcile_keys(
            check_id="IPE-AC07-02", population="Master users",
            description=d.ipe_checks[1].description,
            source_a=f"RDS MasterUsername ({inst_ev})",
            keys_a=[f"{i.identifier}/{i.master_username}" for i in pops.production],
            source_b=f"Export rows of type master ({acct_ev})",
            keys_b=[a.key for a in pops.accounts.value
                    if a.account_type == "master" and a.database in pops.by_db],
            only_in_a_label="Master user missing from the export",
            only_in_b_label="Export master not the RDS master user",
            evidence_refs=[inst_ev, acct_ev])
        iam_db = compare_fields(
            check_id="IPE-AC07-04", population="IAM database authentication",
            description=d.ipe_checks[3].description,
            source_a=f"RDS IAMDatabaseAuthenticationEnabled ({inst_ev})",
            records_a={i.identifier: {"iam": i.iam_auth} for i in pops.production},
            source_b=f"Export accounts with auth_method iam ({acct_ev})",
            records_b={i.identifier: {"iam": any(a.auth_method == "iam" for a in
                                                 pops.accounts.value
                                                 if a.database == i.identifier)}
                       for i in pops.production},
            fields=[("iam", "iam")],
            equal=lambda _f, enabled, used: bool(enabled) or not used,
            evidence_refs=[inst_ev, acct_ev])
        return [scope, masters,
                principals_vs_authorization_details("IPE-AC07-03", d.ipe_checks[2].description,
                                                    pops.users, pops.roles, pops.authz),
                iam_db]

    # -------------------------------------------------------------- population
    def occurrences(self, pops: AC07Populations, ctx: RunContext) -> list[Occurrence]:
        return [Occurrence(key=i.key, label=i.name, fields={"Type": i.kind,
                                                           "Databases": ", ".join(i.databases)})
                for i in pops.items]

    def population_tables(self, pops: AC07Populations, ctx: RunContext) -> list[Table]:
        rows: list[list[object]] = []
        for i in pops.items:
            if i.account:
                a = i.account
                rows.append([i.kind, i.name, a.database, a.account_type, "; ".join(a.privileges),
                             a.owner_email or "(none)", a.last_login])
            else:
                rows.append([i.kind, i.name, ", ".join(i.databases), "IAM",
                             "; ".join(sorted({f"{p.label} ({p.policy})" for p in i.paths})),
                             self._holder_label(pops, i), None])
        ev = [pops.accounts.evidence.evidence_id, pops.instances.evidence.evidence_id,
              pops.authz.evidence.evidence_id]
        dbs = [[i.identifier, i.engine, ", ".join(i.log_exports) or "(none)",
                i.parameter_group, i.activity_stream or "(not started)",
                "Yes" if i.iam_auth else "No", *self._logged(pops, i.identifier)]
               for i in pops.production]
        read_only = [[a.database, a.db_user, a.account_type, "; ".join(a.privileges),
                      a.owner_email or "(none)"]
                     for a in pops.accounts.value if a.database in pops.by_db and not has_write(a)]
        return [
            Table(title="Principals with write access to production databases",
                  columns=["Type", "Principal", "Databases", "Account type",
                           "Privileges / access path", "Owner", "Last login (UTC)"],
                  rows=rows, evidence_ids=ev,
                  note="Admin-equivalent IAM principals are tested in AC-03."),
            Table(title=f"Production databases (RDS, tag {pops.production_tag})",
                  columns=["Database", "Engine", "Log exports", "Parameter group",
                           "Activity stream", "IAM auth", "Statements audited", "Basis"],
                  rows=dbs, evidence_ids=[pops.instances.evidence.evidence_id,
                                          pops.params.evidence.evidence_id]),
            Table(title="Excluded: read-only database accounts",
                  columns=["Database", "User", "Account type", "Privileges", "Owner"],
                  rows=read_only, evidence_ids=[pops.accounts.evidence.evidence_id]),
        ]

    @staticmethod
    def _logged(pops: AC07Populations, db: str) -> list[str]:
        ok, why = pops.logging(db)
        return ["Yes" if ok else "No", why]

    @staticmethod
    def _holder_label(pops: AC07Populations, i: Item) -> str:
        return pops.holder_email(i) or ("(role)" if i.kind == IAM_ROLE else "(none)")

    # -------------------------------------------------------------------- tests
    def test(self, occurrence: Occurrence, pops: AC07Populations, ctx: RunContext,
             attributes: list[str]) -> list[AttributeResult]:
        item = pops.by_key[occurrence.key]
        out: list[AttributeResult] = []
        if "A" in attributes:
            out.append(self._test_justification(item, pops))
        if "B" in attributes:
            out.append(self._test_not_shared(item, pops))
        if "C" in attributes:
            out.append(self._test_logged(item, pops))
        return out

    def _test_justification(self, item: Item, pops: AC07Populations) -> AttributeResult:
        refs = (pops.register.evidence.evidence_id,)
        g = pops.grant_for(item)
        if g is None or not g.justification.strip():
            return AttributeResult("A", Result.EXCEPTION, "Not on the privileged access "
                                   "register: no justification or approval on file.",
                                   evidence_refs=refs)
        if not g.approved_by_email:
            return AttributeResult("A", Result.EXCEPTION, f'Register entry "{g.justification}" '
                                   "has no approver.", evidence_refs=refs)
        holder = pops.holder_email(item)
        if holder and holder.lower() == g.approved_by_email.lower():
            return AttributeResult("A", Result.EXCEPTION, f"Approved by {g.approved_by_email}, "
                                   "who holds or owns the access.", evidence_refs=refs)
        return AttributeResult("A", Result.PASS,
                               f'"{g.justification}"; approved by {g.approved_by_email} on '
                               f"{g.approved_on}.", evidence_refs=refs)

    def _test_not_shared(self, item: Item, pops: AC07Populations) -> AttributeResult:
        if item.account:
            return self._shared_db(item.account, pops)
        if item.kind == IAM_ROLE:
            role = next((r for r in pops.roles.value if r.name == item.name), None)
            trust = sorted({str(v) for st in _as_list((role.trust_policy if role else {})
                                                     .get("Statement"))
                            for vals in (st.get("Principal") or {}).values()
                            for v in _as_list(vals)}) if role else []
            return AttributeResult("B", Result.PASS,
                                   f"Role: temporary credentials per session, each assumption "
                                   f"attributed in CloudTrail (trusted: {', '.join(trust)}).",
                                   evidence_refs=(pops.roles.evidence.evidence_id,))
        refs = (pops.creds.evidence.evidence_id, pops.idmap.evidence.evidence_id)
        emp = pops.linked_employee(item.name)
        user = next((u for u in pops.users.value if u.name == item.name), None)
        if emp and not (user and user.path == SERVICE_PATH):
            return AttributeResult("B", Result.PASS, f"Named user linked to {emp.full_name} "
                                   f"({emp.email}).", evidence_refs=refs)
        c = pops.creds.value.users().get(item.name)
        owner = pops.holder_email(item) or "(no owner tag)"
        if c and c.password_enabled:
            last = (f", last used {c.password_last_used:%Y-%m-%d}" if c.password_last_used
                    else "")
            return AttributeResult("B", Result.EXCEPTION,
                                   f"Non-human user (owner {owner}) has a console password"
                                   f"{last}: anyone holding the password can sign in, so "
                                   "activity cannot be traced to one person.",
                                   evidence_refs=refs)
        return AttributeResult("B", Result.PASS, f"Non-human user owned by {owner}; "
                               "programmatic access only.", evidence_refs=refs)

    def _shared_db(self, a: DbAccount, pops: AC07Populations) -> AttributeResult:
        refs = (pops.accounts.evidence.evidence_id, pops.roster.evidence.evidence_id)
        emp = pops.employee(a.owner_email)
        if a.account_type == "shared":
            return AttributeResult("B", Result.EXCEPTION,
                                   f"Shared account with {'; '.join(a.privileges)}"
                                   f"{', no owner' if not a.owner_email else ''}: activity "
                                   "cannot be traced to one person.", evidence_refs=refs)
        if a.account_type == "named":
            if emp is None:
                return AttributeResult("B", Result.EXCEPTION, f"Named account; owner "
                                       f"{a.owner_email or '(none)'} not in the HR roster.",
                                       evidence_refs=refs)
            if emp.termination_date:
                return AttributeResult("B", Result.EXCEPTION, f"Named account of "
                                       f"{emp.full_name}, who left on {emp.termination_date}.",
                                       evidence_refs=refs)
            return AttributeResult("B", Result.PASS, f"Named account of {emp.full_name}.",
                                   evidence_refs=refs)
        role = "custodian" if a.account_type == "master" else "owner"
        if not a.owner_email:
            return AttributeResult("B", Result.EXCEPTION, f"{a.account_type.capitalize()} "
                                   f"account with no documented {role}.", evidence_refs=refs)
        return AttributeResult("B", Result.PASS, f"{a.account_type.capitalize()} account; "
                               f"{role} {a.owner_email}.", evidence_refs=refs)

    def _test_logged(self, item: Item, pops: AC07Populations) -> AttributeResult:
        refs = (pops.instances.evidence.evidence_id, pops.params.evidence.evidence_id)
        sql = item.sql_databases
        if not sql:
            return AttributeResult("C", Result.PASS,
                                   "Control-plane access only (master password reset): each "
                                   "reset is a CloudTrail management event, and SQL then runs "
                                   "as the master user, tested as its own item.",
                                   evidence_refs=refs)
        gaps: list[str] = []
        basis: list[str] = []
        for db in sql:
            ok, why = pops.logging(db)
            (basis if ok else gaps).append(f"{db}: {why}")
        if gaps:
            return AttributeResult("C", Result.EXCEPTION,
                                   "Statements not audited on " + "; ".join(gaps) + ".",
                                   evidence_refs=refs)
        return AttributeResult("C", Result.PASS, "; ".join(basis) + ".", evidence_refs=refs)
