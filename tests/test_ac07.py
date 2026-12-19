"""AC-07 unit tests: IAM path analysis, audit logging, attributes, IPE and adapters."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import boto3
import pytest
from moto import mock_aws

from itgc.adapters.aws_iam import LiveAwsTransport
from itgc.adapters.aws_rds import RdsInventory
from itgc.adapters.capabilities import (
    AuthorizationSnapshot,
    CredentialReport,
    CredentialStatus,
    DbAccount,
    DbInstance,
    DirectoryRole,
    DirectoryUser,
    Employee,
    Entitlements,
    IdentityLink,
    PrivilegedGrant,
)
from itgc.adapters.csv_reports import DbAccountRow, parse_rows
from itgc.config import RunConfig
from itgc.controls.ac07_database_access.control import (
    CONTROL_PLANE,
    SQL,
    AC07DatabaseAccess,
    AC07Populations,
    audit_logging,
    has_write,
    iam_paths,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Occurrence, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import IPECheckResult, IPEResult
from tests.conftest import sourced

NOW = datetime(2026, 12, 19, 15, 30, tzinfo=UTC)
ACCT = "111122223333"
ARN = f"arn:aws:rds:us-east-1:{ACCT}:db:"
CUST = f"arn:aws:iam::{ACCT}:policy/"
GOOD_PARAMS = {"audited": {"shared_preload_libraries": "pgaudit", "pgaudit.log": "write,ddl"}}


def inst(ident: str, *, env: str = "production", exports: tuple[str, ...] = ("postgresql",),
         group: str = "audited", stream: str | None = None, iam: bool = True,
         engine: str = "postgres") -> DbInstance:
    return DbInstance(ident, ARN + ident, f"db-{ident.upper()}", None, engine, "postgres", iam,
                      exports, group, stream, {"environment": env})


def allow(actions: list[str], resource: Any = "*", **extra: Any) -> dict[str, Any]:
    return {"Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource,
                           **extra}]}


def acct(db: str, user: str, kind: str = "named", privs: str = "SELECT;UPDATE",
         owner: str | None = "dev@x.example", auth: str = "password") -> DbAccount:
    return DbAccount(db, user, kind, tuple(privs.split(";")), owner, auth, date(2024, 1, 1),
                     None)


def emp(email: str, term: date | None = None) -> Employee:
    return Employee(email.split("@")[0], email.split("@")[0].title(), email, "IT", "Eng", None,
                    date(2020, 1, 1), term, "Terminated" if term else "Active")


def snapshot(users: dict[str, dict[str, Any]] | None = None,
             roles: dict[str, dict[str, Any]] | None = None,
             tags: dict[str, dict[str, str]] | None = None) -> AuthorizationSnapshot:
    pols: dict[str, dict[str, Any]] = {}

    def ent(kind: Any, name: str, doc: dict[str, Any]) -> Entitlements:
        arn = CUST + f"{name}-policy"
        pols[arn] = {"name": f"{name}-policy", "document": doc}
        return Entitlements(kind, name, f"arn:{name}", None, managed_policy_arns=(arn,),
                            tags=(tags or {}).get(name, {}))

    us = {n: ent("user", n, d) for n, d in (users or {}).items()}
    rs = {n: ent("role", n, d) for n, d in (roles or {}).items()}
    return AuthorizationSnapshot(us, rs, {}, pols)


def build(
    *,
    instances: list[DbInstance] | None = None,
    params: dict[str, dict[str, str]] | None = None,
    accounts: list[DbAccount] | None = None,
    snap: AuthorizationSnapshot | None = None,
    console: set[str] | None = None,
    register: list[PrivilegedGrant] | None = None,
    roster: list[Employee] | None = None,
    links: list[IdentityLink] | None = None,
) -> AC07Populations:
    instances = instances if instances is not None else [inst("ledger"), inst("dev", env="dev")]
    accounts = accounts if accounts is not None else [
        acct("ledger", "postgres", "master", "rds_superuser", "dba@x.example"),
        acct("ledger", "dev_user")]
    snap = snap or snapshot()
    users = [DirectoryUser(n, n, f"arn:{n}", "/service/" if n.startswith("svc") else "/", NOW)
             for n in snap.users]
    trust = {"Statement": [{"Principal": {"Service": "x.amazonaws.com"}}]}
    roles = [DirectoryRole(n, n, f"arn:{n}", "/", NOW, trust_policy=trust) for n in snap.roles]
    creds = [CredentialStatus(n, f"arn:{n}", NOW, n in (console or set()), None, False,
                              False, None, None, False, None, None) for n in snap.users]
    if register is None:
        register = [PrivilegedGrant("Database", "db_user", a.key, "Needed", "boss@x.example",
                                    date(2024, 1, 1)) for a in accounts]
        register += [PrivilegedGrant("AWS RDS", "user", n, "Needed", "boss@x.example",
                                     date(2024, 1, 1)) for n in snap.users]
    return AC07Populations(
        instances=sourced(instances, "E-001"), params=sourced(params or GOOD_PARAMS, "E-002"),
        accounts=sourced(accounts, "E-003"), users=sourced(users, "E-004"),
        roles=sourced(roles, "E-005"), authz=sourced(snap, "E-006"),
        creds=sourced(CredentialReport(NOW, creds), "E-007"),
        register=sourced(register, "E-008"),
        roster=sourced(roster or [emp("dev@x.example"), emp("dba@x.example"),
                                  emp("boss@x.example")], "E-009"),
        idmap=sourced(links or [], "E-010"), production_tag="environment=production")


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), NOW)


def res(p: AC07Populations, ctx: RunContext, key: str) -> dict[str, AttributeResult]:
    rs = AC07DatabaseAccess().test(Occurrence(key, key), p, ctx, ["A", "B", "C"])
    return {r.attribute_id: r for r in rs}


def outcome(p: AC07Populations, ctx: RunContext, key: str) -> str:
    return "".join(r.result.value[0] for r in res(p, ctx, key).values())


# ---------------------------------------------------------------- population


def test_population_is_write_accounts_on_production_databases() -> None:
    p = build(accounts=[acct("ledger", "w"), acct("ledger", "ro", privs="SELECT"),
                        acct("dev", "devw")])
    assert [i.key for i in p.items] == ["Database user:ledger/w"]


@pytest.mark.parametrize(("privs", "write"), [
    ("SELECT", False), ("SELECT;UPDATE", True), ("rds_superuser", True), ("ALL", True),
    ("pg_read_all_data", False), ("delete", True)])
def test_write_privileges(privs: str, write: bool) -> None:
    assert has_write(acct("db", "u", privs=privs)) is write


@pytest.mark.parametrize(("doc", "expected"), [
    (allow(["rds-data:ExecuteStatement"]), [("ledger", SQL)]),
    (allow(["rds-data:*"], ARN + "ledger"), [("ledger", SQL)]),
    (allow(["rds-data:ExecuteStatement"], ARN + "other"), []),
    (allow(["rds:*"]), [("ledger", CONTROL_PLANE)]),
    (allow(["rds:Describe*"]), []),
    (allow(["rds-db:connect"], f"arn:aws:rds-db:us-east-1:{ACCT}:dbuser:db-LEDGER/app"),
     [("ledger", SQL)]),
    (allow(["rds-db:connect"], f"arn:aws:rds-db:us-east-1:{ACCT}:dbuser:db-OTHER/app"), []),
    ({"Statement": [{"Effect": "Allow", "NotAction": ["rds-data:*", "rds-db:*"],
                     "Resource": ARN + "*"}]}, [("ledger", CONTROL_PLANE)]),
    ({"Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}, []),
])
def test_iam_paths(doc: dict[str, Any], expected: list[tuple[str, str]]) -> None:
    snap = snapshot(users={"u": doc})
    paths = iam_paths(snap, snap.users["u"], [inst("ledger")])
    assert sorted({(x.database, x.kind) for x in paths}) == expected


def test_admins_left_to_ac03_and_non_production_ignored() -> None:
    snap = snapshot(users={"admin": allow(["*"]), "svc-etl": allow(["rds-data:*"])},
                    roles={"dev-only": allow(["rds-data:*"], ARN + "dev")})
    assert [i.key for i in build(accounts=[], snap=snap).items] == ["IAM user:svc-etl"]


# ---------------------------------------------------------------- logging


@pytest.mark.parametrize(("instance", "params", "ok", "why"), [
    (inst("a"), GOOD_PARAMS, True, "pgaudit"),
    (inst("a", exports=()), GOOD_PARAMS, False, "not exported"),
    (inst("a", group="plain"), {"plain": {"shared_preload_libraries": "pg_stat_statements"}},
     False, "pgaudit not loaded"),
    (inst("a"), {"audited": {"shared_preload_libraries": "pgaudit", "pgaudit.log": "ddl"}},
     False, "does not include write"),
    (inst("a", exports=(), stream="started"), {}, True, "Activity Streams"),
    (inst("a", engine="mysql", exports=("audit",)), {}, True, "Audit log"),
    (inst("a", engine="mysql", exports=("error",)), {}, False, "not exported"),
    (inst("a", engine="sqlserver-se"), {}, False, "not evaluated"),
])
def test_audit_logging(instance: DbInstance, params: dict[str, dict[str, str]], ok: bool,
                       why: str) -> None:
    got, reason = audit_logging(instance, params)
    assert got is ok and why in reason


# ---------------------------------------------------------------- attributes


def test_approved_named_account_on_logged_database(ctx: RunContext) -> None:
    assert outcome(build(), ctx, "Database user:ledger/dev_user") == "PPP"


def test_not_on_register(ctx: RunContext) -> None:
    p = build(register=[])
    assert res(p, ctx, "Database user:ledger/dev_user")["A"].result is Result.EXCEPTION


def test_owner_approved_own_access(ctx: RunContext) -> None:
    reg = [PrivilegedGrant("Database", "db_user", "ledger/dev_user", "Needed", "dev@x.example",
                           date(2024, 1, 1))]
    r = res(build(register=reg), ctx, "Database user:ledger/dev_user")["A"]
    assert r.result is Result.EXCEPTION and "holds or owns" in r.comment


@pytest.mark.parametrize(("account", "roster", "expected"), [
    (acct("ledger", "dba", "shared", "ALL", None), None, "E"),
    (acct("ledger", "u", owner="ghost@x.example"), None, "E"),
    (acct("ledger", "u"), [emp("dev@x.example", term=date(2026, 5, 1))], "E"),
    (acct("ledger", "app", "service", owner=None), None, "E"),
    (acct("ledger", "app", "service"), None, "P"),
    (acct("ledger", "postgres", "master", "rds_superuser", None), None, "E"),
])
def test_shared_database_accounts(ctx: RunContext, account: DbAccount,
                                  roster: list[Employee] | None, expected: str) -> None:
    p = build(accounts=[account], roster=roster)
    assert res(p, ctx, f"Database user:{account.key}")["B"].result.value[0] == expected


def test_service_iam_user_with_console_password_is_shared(ctx: RunContext) -> None:
    snap = snapshot(users={"svc-etl": allow(["rds-data:*"])},
                    tags={"svc-etl": {"owner": "dev@x.example"}})
    r = res(build(accounts=[], snap=snap, console={"svc-etl"}), ctx, "IAM user:svc-etl")["B"]
    assert r.result is Result.EXCEPTION and "console password" in r.comment
    r = res(build(accounts=[], snap=snap), ctx, "IAM user:svc-etl")["B"]
    assert r.result is Result.PASS


def test_named_iam_user_linked_to_employee(ctx: RunContext) -> None:
    snap = snapshot(users={"d.ev": allow(["rds-db:connect"])})
    p = build(accounts=[], snap=snap, links=[IdentityLink("dev", "d.ev", None)])
    r = res(p, ctx, "IAM user:d.ev")
    assert r["B"].result is Result.PASS and "Dev" in r["B"].comment


def test_unlogged_database_fails_c(ctx: RunContext) -> None:
    p = build(instances=[inst("ledger", group="plain")], params={"plain": {}})
    r = res(p, ctx, "Database user:ledger/dev_user")["C"]
    assert r.result is Result.EXCEPTION and "pgaudit not loaded" in r.comment


def test_control_plane_only_passes_c(ctx: RunContext) -> None:
    snap = snapshot(roles={"tf": allow(["rds:*"])})
    reg = [PrivilegedGrant("AWS RDS", "role", "tf", "IaC", "boss@x.example", date(2024, 1, 1))]
    p = build(instances=[inst("ledger", group="plain")], params={"plain": {}}, accounts=[],
              snap=snap, register=reg)
    assert outcome(p, ctx, "IAM role:tf") == "PPP"


# ---------------------------------------------------------------- IPE


def ipe(p: AC07Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in AC07DatabaseAccess().ipe_checks(p, ctx)}


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_export_missing_a_database(ctx: RunContext) -> None:
    p = build(instances=[inst("ledger"), inst("recon")])
    r = ipe(p, ctx)
    assert [d.key for d in r["IPE-AC07-01"].unexplained] == ["recon"]
    assert [d.key for d in r["IPE-AC07-02"].unexplained] == ["recon/postgres"]


def test_ipe_iam_auth_disagrees(ctx: RunContext) -> None:
    p = build(instances=[inst("ledger", iam=False)],
              accounts=[acct("ledger", "postgres", "master", "rds_superuser"),
                        acct("ledger", "u", auth="iam")])
    assert ipe(p, ctx)["IPE-AC07-04"].result is IPEResult.EXCEPTION
    p2 = build(instances=[inst("ledger", iam=True)])  # enabled but unused is fine
    assert ipe(p2, ctx)["IPE-AC07-04"].result is IPEResult.PASS


# ---------------------------------------------------------------- adapters


def test_db_account_export_validates_types() -> None:
    header = (b"database,db_user,account_type,privileges,owner_email,auth_method,created,"
              b"last_login\n")
    rows = parse_rows(header + b"ledger,u,named,SELECT;UPDATE,a@x,iam,2024-01-01,\n",
                      DbAccountRow, "t.csv")
    assert rows[0].auth_method == "iam" and rows[0].last_login is None
    with pytest.raises(ValueError, match="account_type"):
        parse_rows(header + b"ledger,u,admin,ALL,,password,,\n", DbAccountRow, "t.csv")


@pytest.fixture
def aws_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for k in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield


def test_rds_inventory_live(aws_env: None, tmp_path: Path) -> None:
    rds = boto3.client("rds")
    rds.create_db_parameter_group(DBParameterGroupName="audited",
                                  DBParameterGroupFamily="postgres15", Description="x")
    rds.modify_db_parameter_group(DBParameterGroupName="audited", Parameters=[
        {"ParameterName": "pgaudit.log", "ParameterValue": "write",
         "ApplyMethod": "immediate"}])
    rds.create_db_instance(DBInstanceIdentifier="ledger", Engine="postgres",
                           DBInstanceClass="db.t3.micro", MasterUsername="postgres",
                           MasterUserPassword="x" * 12, DBParameterGroupName="audited",
                           EnableIAMDatabaseAuthentication=True,
                           Tags=[{"Key": "environment", "Value": "production"}])
    inv = RdsInventory(LiveAwsTransport(None, "us-east-1"), EvidenceStore(tmp_path, "live"),
                       "arn:test", "us-east-1")
    got = inv.instances()
    i = got.value[0]
    assert (i.identifier, i.master_username, i.parameter_group, i.tags) == (
        "ledger", "postgres", "audited", {"environment": "production"})
    assert got.evidence.raw_path == "evidence/aws/rds/DescribeDBInstances.json"
    params = inv.parameters(["audited"])
    assert params.value["audited"]["pgaudit.log"] == "write"
    assert params.evidence.raw_path == "evidence/aws/rds/DescribeDBParameters.json"

