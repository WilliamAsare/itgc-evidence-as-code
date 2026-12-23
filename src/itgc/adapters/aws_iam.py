"""AWS IAM adapter.

Two layers:
  * a transport that returns raw response bytes (LiveAwsTransport calls boto3;
    FixtureAwsTransport reads bundled synthetic responses of the same shape), and
  * AwsIamDirectory, which captures those bytes as evidence and normalizes them.

The normalizer is identical in demo and live mode, so the demo exercises the
real parsing path. The live transport refuses any API operation that is not on
a read-only allow-list, enforced by a botocore event hook.
"""

from __future__ import annotations

import csv
import io
import json
import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol, TypeVar

import yaml

from itgc.adapters.capabilities import (
    AccessKey,
    AuthorizationSnapshot,
    CredentialReport,
    CredentialStatus,
    DirectoryRole,
    DirectoryUser,
    Entitlements,
    PasswordPolicy,
)
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import EvidenceRecord, Sourced

T = TypeVar("T")

READ_ONLY_PREFIXES = ("List", "Get", "Describe")
READ_ONLY_EXACT = frozenset({"GenerateCredentialReport", "LookupEvents"})


class ReadOnlyViolation(RuntimeError):
    """Raised before any non-read-only AWS API call leaves the process."""


def is_read_only(operation: str) -> bool:
    return operation.startswith(READ_ONLY_PREFIXES) or operation in READ_ONLY_EXACT


def _read_only_guard(model: Any = None, **_: Any) -> None:
    name = getattr(model, "name", "")
    if not is_read_only(name):
        raise ReadOnlyViolation(f"blocked non-read-only AWS operation: {name}")


def guard_client(client: Any) -> Any:
    client.meta.events.register("before-call", _read_only_guard)
    return client


@dataclass
class RawResponse:
    raw: bytes
    call: str
    parameters: dict[str, Any]
    started_at: datetime
    completed_at: datetime
    source_as_of: datetime | None = None
    notes: str = ""


class AwsTransport(Protocol):
    mode: str

    def caller_identity(self) -> str: ...
    def paginate(self, operation: str, result_keys: list[str]) -> RawResponse: ...
    def credential_report(self) -> RawResponse: ...
    def list_access_keys(self, user: str) -> RawResponse: ...
    def rds_paginate(self, operation: str, params: dict[str, Any]) -> RawResponse: ...
    def read(self, service: str, operation: str, params: dict[str, Any],
             allowed_errors: tuple[str, ...] = ()) -> RawResponse: ...
    def get_single(self, operation: str) -> RawResponse: ...
    def lookup_events(self, key: str, value: str, start: datetime, end: datetime
                      ) -> RawResponse: ...
    def event_history_start(self) -> datetime: ...


LOOKUP_EVENTS_RETENTION_DAYS = 90


# Single-response IAM operations: name -> boto3 method name.
_SINGLE = {
    "GetAccountPasswordPolicy": "get_account_password_policy",
    "GetAccountSummary": "get_account_summary",
}

# Paginated IAM operations used by this adapter: name -> boto3 method name.
_PAGINATED = {
    "ListUsers": "list_users",
    "ListRoles": "list_roles",
    "GetAccountAuthorizationDetails": "get_account_authorization_details",
}


class LiveAwsTransport:
    mode = "live"

    def __init__(self, profile: str | None, region: str) -> None:
        import boto3

        self._session = boto3.Session(profile_name=profile, region_name=region)
        self._iam = guard_client(self._session.client("iam"))
        self._sts = guard_client(self._session.client("sts"))
        self._cloudtrail = guard_client(self._session.client("cloudtrail"))
        self._rds = guard_client(self._session.client("rds"))
        self._clients: dict[str, Any] = {}
        self._opened_at = datetime.now(UTC)

    def lookup_events(self, key: str, value: str, start: datetime, end: datetime
                      ) -> RawResponse:
        params = {"LookupAttributes": [{"AttributeKey": key, "AttributeValue": value}],
                  "StartTime": start, "EndTime": end}
        started = datetime.now(UTC)
        pages = list(self._cloudtrail.get_paginator("lookup_events").paginate(**params))
        completed = datetime.now(UTC)
        return RawResponse(
            raw=json_bytes(pages),
            call=(f"cloudtrail:LookupEvents {key}={value} (boto3 paginator, all pages; "
                  f"{len(pages)} page(s))"),
            parameters={"AttributeKey": key, "AttributeValue": value,
                        "StartTime": start.isoformat(), "EndTime": end.isoformat()},
            started_at=started,
            completed_at=completed,
            source_as_of=completed,
        )

    def event_history_start(self) -> datetime:
        return self._opened_at - timedelta(days=LOOKUP_EVENTS_RETENTION_DAYS)

    def get_single(self, operation: str) -> RawResponse:
        """One non-paginated read. A missing password policy (NoSuchEntity) is evidence,
        not a failure: it is recorded as such in the raw output."""
        from botocore.exceptions import ClientError

        started = datetime.now(UTC)
        try:
            resp = getattr(self._iam, _SINGLE[operation])()
            resp.pop("ResponseMetadata", None)
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "NoSuchEntity":
                raise
            resp = {"Error": {"Code": "NoSuchEntity",
                              "Message": str(exc.response["Error"].get("Message", ""))}}
        completed = datetime.now(UTC)
        return RawResponse(raw=json_bytes(resp), call=f"iam:{operation}", parameters={},
                           started_at=started, completed_at=completed, source_as_of=completed)

    def read(self, service: str, operation: str, params: dict[str, Any],
             allowed_errors: tuple[str, ...] = ()) -> RawResponse:
        """One read-only call (paginated when boto3 can paginate it). Errors listed in
        allowed_errors (e.g. NoSuchBucketPolicy) are evidence: they are kept as the response."""
        from botocore.exceptions import ClientError

        client = self._clients.get(service)
        if client is None:
            client = self._clients[service] = guard_client(self._session.client(service))
        method = re.sub(r"(?<!^)(?=[A-Z])", "_", operation).lower()
        started = datetime.now(UTC)
        try:
            if client.can_paginate(method):
                body: Any = list(client.get_paginator(method).paginate(**params))
                for page in body:
                    page.pop("ResponseMetadata", None)
            else:
                body = getattr(client, method)(**params)
                body.pop("ResponseMetadata", None)
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in allowed_errors:
                raise
            body = {"Error": {"Code": code,
                              "Message": str(exc.response["Error"].get("Message", ""))}}
        completed = datetime.now(UTC)
        return RawResponse(raw=json_bytes(body), call=f"{service}:{operation}",
                           parameters=params, started_at=started, completed_at=completed,
                           source_as_of=completed)

    def rds_paginate(self, operation: str, params: dict[str, Any]) -> RawResponse:
        method = {"DescribeDBInstances": "describe_db_instances",
                  "DescribeDBParameters": "describe_db_parameters"}[operation]
        started = datetime.now(UTC)
        pages = list(self._rds.get_paginator(method).paginate(**params))
        completed = datetime.now(UTC)
        for page in pages:
            page.pop("ResponseMetadata", None)
        return RawResponse(
            raw=json_bytes(pages),
            call=f"rds:{operation} (boto3 paginator, all pages; {len(pages)} page(s))",
            parameters=params, started_at=started, completed_at=completed,
            source_as_of=completed)

    def list_access_keys(self, user: str) -> RawResponse:
        started = datetime.now(UTC)
        pages = list(self._iam.get_paginator("list_access_keys").paginate(UserName=user))
        completed = datetime.now(UTC)
        return RawResponse(
            raw=json_bytes(pages),
            call=f"iam:ListAccessKeys UserName={user} (boto3 paginator, all pages)",
            parameters={"UserName": user},
            started_at=started,
            completed_at=completed,
            source_as_of=completed,
        )

    def caller_identity(self) -> str:
        return str(self._sts.get_caller_identity()["Arn"])

    def paginate(self, operation: str, result_keys: list[str]) -> RawResponse:
        method = _PAGINATED[operation]
        started = datetime.now(UTC)
        pages = list(self._iam.get_paginator(method).paginate())
        completed = datetime.now(UTC)
        return RawResponse(
            raw=json_bytes(pages),
            call=f"iam:{operation} (boto3 paginator, all pages; {len(pages)} page(s))",
            parameters={},
            started_at=started,
            completed_at=completed,
            source_as_of=completed,
        )

    def credential_report(self) -> RawResponse:
        started = datetime.now(UTC)
        for _ in range(30):
            if self._iam.generate_credential_report()["State"] == "COMPLETE":
                break
            time.sleep(2)
        else:
            raise TimeoutError("credential report generation did not complete within 60s")
        resp = self._iam.get_credential_report()
        completed = datetime.now(UTC)
        return RawResponse(
            raw=resp["Content"],
            call="iam:GenerateCredentialReport then iam:GetCredentialReport (Content, decoded CSV)",
            parameters={},
            started_at=started,
            completed_at=completed,
            source_as_of=resp["GeneratedTime"].astimezone(UTC),
        )


class FixtureAwsTransport:
    """Serves bundled synthetic responses shaped exactly like the live ones."""

    mode = "demo"

    def __init__(self, fixture_dir: Path) -> None:
        self._dir = fixture_dir
        meta = yaml.safe_load((fixture_dir / "fixture.yaml").read_text(encoding="utf-8"))
        self._captured_at: datetime = _dt(meta["captured_at"])  # type: ignore[assignment]
        self._caller: str = meta["caller_identity"]
        self._cr_generated: datetime = _dt(meta["credential_report_generated_at"])  # type: ignore[assignment]
        self._call_times: dict[str, datetime] = {
            k: _dt(v) for k, v in meta.get("call_times", {}).items()  # type: ignore[misc]
        }
        self._history_start = _dt(meta.get("event_history_start")) or self._captured_at
        self._history_note: str = meta.get("event_history_note", "")

    @property
    def captured_at(self) -> datetime:
        """When the bundled snapshot was taken: the 'now' that demo results are measured at."""
        return self._captured_at

    def lookup_events(self, key: str, value: str, start: datetime, end: datetime
                      ) -> RawResponse:
        path = self._dir / "cloudtrail" / f"LookupEvents_{key}_{value}.json"
        raw = path.read_bytes() if path.exists() else json_bytes([{"Events": []}])
        now = datetime.now(UTC)
        return RawResponse(
            raw=raw,
            call=f"cloudtrail:LookupEvents {key}={value} (boto3 paginator, all pages)",
            parameters={"AttributeKey": key, "AttributeValue": value,
                        "StartTime": start.isoformat(), "EndTime": end.isoformat()},
            started_at=now,
            completed_at=now,
            source_as_of=self._captured_at,
            notes="DEMO: synthetic CloudTrail events. " + self._history_note,
        )

    def event_history_start(self) -> datetime:
        return self._history_start

    def caller_identity(self) -> str:
        return self._caller

    def paginate(self, operation: str, result_keys: list[str]) -> RawResponse:
        raw = (self._dir / "iam" / f"{operation}.json").read_bytes()
        pages = json.loads(raw)
        now = datetime.now(UTC)
        return RawResponse(
            raw=raw,
            call=f"iam:{operation} (boto3 paginator, all pages; {len(pages)} page(s))",
            parameters={},
            started_at=now,
            completed_at=now,
            source_as_of=self._call_times.get(operation, self._captured_at),
            notes="DEMO: synthetic response bundled with the tool.",
        )

    def get_single(self, operation: str) -> RawResponse:
        raw = (self._dir / "iam" / f"{operation}.json").read_bytes()
        now = datetime.now(UTC)
        return RawResponse(raw=raw, call=f"iam:{operation}", parameters={}, started_at=now,
                           completed_at=now,
                           source_as_of=self._call_times.get(operation, self._captured_at),
                           notes="DEMO: synthetic response bundled with the tool.")

    def read(self, service: str, operation: str, params: dict[str, Any],
             allowed_errors: tuple[str, ...] = ()) -> RawResponse:
        suffix = "".join(f"_{str(v).rsplit('/', 1)[-1].rsplit(':', 1)[-1]}"
                         for v in params.values() if not isinstance(v, bool))
        raw = (self._dir / service / f"{operation}{suffix}.json").read_bytes()
        now = datetime.now(UTC)
        return RawResponse(raw=raw, call=f"{service}:{operation}", parameters=params,
                           started_at=now, completed_at=now,
                           source_as_of=self._call_times.get(operation, self._captured_at),
                           notes="DEMO: synthetic response bundled with the tool.")

    def rds_paginate(self, operation: str, params: dict[str, Any]) -> RawResponse:
        suffix = "".join(f"_{v}" for v in params.values())
        raw = (self._dir / "rds" / f"{operation}{suffix}.json").read_bytes()
        now = datetime.now(UTC)
        return RawResponse(raw=raw, call=f"rds:{operation} (boto3 paginator, all pages)",
                           parameters=params, started_at=now, completed_at=now,
                           source_as_of=self._call_times.get(operation, self._captured_at),
                           notes="DEMO: synthetic response bundled with the tool.")

    def list_access_keys(self, user: str) -> RawResponse:
        path = self._dir / "iam" / f"ListAccessKeys_{user}.json"
        raw = path.read_bytes() if path.exists() else json_bytes([{"AccessKeyMetadata": []}])
        now = datetime.now(UTC)
        return RawResponse(
            raw=raw,
            call=f"iam:ListAccessKeys UserName={user} (boto3 paginator, all pages)",
            parameters={"UserName": user},
            started_at=now,
            completed_at=now,
            source_as_of=self._captured_at,
            notes="DEMO: synthetic response bundled with the tool.",
        )

    def credential_report(self) -> RawResponse:
        raw = (self._dir / "iam" / "credential_report.csv").read_bytes()
        now = datetime.now(UTC)
        return RawResponse(
            raw=raw,
            call="iam:GenerateCredentialReport then iam:GetCredentialReport (Content, decoded CSV)",
            parameters={},
            started_at=now,
            completed_at=now,
            source_as_of=self._cr_generated,
            notes="DEMO: synthetic credential report bundled with the tool.",
        )


# --------------------------------------------------------------------------
# Parsing helpers
# --------------------------------------------------------------------------

_CR_NULLS = {"", "N/A", "no_information", "not_supported"}


def _dt(value: Any) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        d = value
    else:
        s = str(value).strip()
        if s in _CR_NULLS:
            return None
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    # Always UTC: boto3 returns some times (CloudTrail EventTime) in the machine's local
    # time zone, and the workpapers label every time UTC.
    return d.astimezone(UTC) if d.tzinfo else d.replace(tzinfo=UTC)


def _bool(value: str) -> bool | None:
    v = value.strip().lower()
    if v == "true":
        return True
    if v == "false":
        return False
    return None


def parse_credential_report(raw: bytes, generated_at: datetime) -> CredentialReport:
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    rows = []
    for r in reader:
        rows.append(
            CredentialStatus(
                user=r["user"],
                arn=r["arn"],
                created=_dt(r["user_creation_time"]),
                password_enabled=_bool(r["password_enabled"]),
                password_last_used=_dt(r["password_last_used"]),
                mfa_active=_bool(r["mfa_active"]) is True,
                access_key_1_active=_bool(r["access_key_1_active"]) is True,
                access_key_1_last_rotated=_dt(r["access_key_1_last_rotated"]),
                access_key_1_last_used=_dt(r["access_key_1_last_used_date"]),
                access_key_2_active=_bool(r["access_key_2_active"]) is True,
                access_key_2_last_rotated=_dt(r["access_key_2_last_rotated"]),
                access_key_2_last_used=_dt(r["access_key_2_last_used_date"]),
            )
        )
    return CredentialReport(generated_at=generated_at, rows=rows)


def _policy_doc(value: Any) -> dict[str, Any]:
    """boto3 decodes policy documents to dicts; raw API output is URL-encoded JSON."""
    if not value:
        return {}
    if isinstance(value, dict):
        return value
    from urllib.parse import unquote

    parsed = json.loads(unquote(str(value)))
    return parsed if isinstance(parsed, dict) else {}


def _items(pages: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    return [item for page in pages for item in page.get(key, [])]


# --------------------------------------------------------------------------
# Adapter
# --------------------------------------------------------------------------


@dataclass
class AwsIamDirectory:
    transport: AwsTransport
    store: EvidenceStore
    _cache: dict[str, Sourced[Any]] = field(default_factory=dict)
    _caller: str | None = None

    @property
    def caller(self) -> str:
        if self._caller is None:
            self._caller = self.transport.caller_identity()
        return self._caller

    @property
    def account_id(self) -> str:
        parts = self.caller.split(":")
        return parts[4] if len(parts) > 4 else "unknown"

    @property
    def system_name(self) -> str:
        return f"AWS IAM (account {self.account_id})"

    def _sourced(
        self,
        key: str,
        fetch: Callable[[], RawResponse],
        relpath: str,
        parse: Callable[[RawResponse], tuple[T, int, str]],
    ) -> Sourced[T]:
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        resp = fetch()
        value, count, extra_notes = parse(resp)
        ev: EvidenceRecord = self.store.capture(
            relpath=relpath,
            raw=resp.raw,
            source_system=self.system_name,
            adapter="aws_iam",
            call=resp.call,
            parameters=resp.parameters,
            started_at=resp.started_at,
            completed_at=resp.completed_at,
            record_count=count,
            source_as_of=resp.source_as_of,
            caller_identity=self.caller,
            notes=" ".join(x for x in (resp.notes, extra_notes) if x),
        )
        self.store.tag_active(ev)
        sourced: Sourced[T] = Sourced(value, ev)
        self._cache[key] = sourced
        return sourced

    def users(self) -> Sourced[list[DirectoryUser]]:
        def parse(resp: RawResponse) -> tuple[list[DirectoryUser], int, str]:
            users = [
                DirectoryUser(
                    name=u["UserName"],
                    user_id=u["UserId"],
                    arn=u["Arn"],
                    path=u.get("Path", "/"),
                    created=_dt(u["CreateDate"]),  # type: ignore[arg-type]
                    password_last_used=_dt(u.get("PasswordLastUsed")),
                )
                for u in _items(json.loads(resp.raw), "Users")
            ]
            return users, len(users), ""

        return self._sourced(
            "users",
            lambda: self.transport.paginate("ListUsers", ["Users"]),
            "aws/iam/ListUsers.json",
            parse,
        )

    def roles(self) -> Sourced[list[DirectoryRole]]:
        def parse(resp: RawResponse) -> tuple[list[DirectoryRole], int, str]:
            roles = [
                DirectoryRole(
                    name=r["RoleName"],
                    role_id=r["RoleId"],
                    arn=r["Arn"],
                    path=r.get("Path", "/"),
                    created=_dt(r["CreateDate"]),  # type: ignore[arg-type]
                    description=r.get("Description", ""),
                    trust_policy=_policy_doc(r.get("AssumeRolePolicyDocument")),
                )
                for r in _items(json.loads(resp.raw), "Roles")
            ]
            return roles, len(roles), ""

        return self._sourced(
            "roles",
            lambda: self.transport.paginate("ListRoles", ["Roles"]),
            "aws/iam/ListRoles.json",
            parse,
        )

    def authorization_details(self) -> Sourced[AuthorizationSnapshot]:
        def parse(resp: RawResponse) -> tuple[AuthorizationSnapshot, int, str]:
            pages = json.loads(resp.raw)
            users = {
                u["UserName"]: Entitlements(
                    principal_type="user",
                    name=u["UserName"],
                    arn=u["Arn"],
                    created=_dt(u.get("CreateDate")),
                    groups=tuple(u.get("GroupList", [])),
                    managed_policy_arns=tuple(
                        p["PolicyArn"] for p in u.get("AttachedManagedPolicies", [])
                    ),
                    inline_policies={
                        p["PolicyName"]: p["PolicyDocument"] for p in u.get("UserPolicyList", [])
                    },
                    tags={t["Key"]: t["Value"] for t in u.get("Tags", [])},
                )
                for u in _items(pages, "UserDetailList")
            }
            roles = {
                r["RoleName"]: Entitlements(
                    principal_type="role",
                    name=r["RoleName"],
                    arn=r["Arn"],
                    created=_dt(r.get("CreateDate")),
                    managed_policy_arns=tuple(
                        p["PolicyArn"] for p in r.get("AttachedManagedPolicies", [])
                    ),
                    inline_policies={
                        p["PolicyName"]: p["PolicyDocument"] for p in r.get("RolePolicyList", [])
                    },
                )
                for r in _items(pages, "RoleDetailList")
            }
            groups = {
                g["GroupName"]: Entitlements(
                    principal_type="group",
                    name=g["GroupName"],
                    arn=g["Arn"],
                    created=_dt(g.get("CreateDate")),
                    managed_policy_arns=tuple(
                        p["PolicyArn"] for p in g.get("AttachedManagedPolicies", [])
                    ),
                    inline_policies={
                        p["PolicyName"]: p["PolicyDocument"] for p in g.get("GroupPolicyList", [])
                    },
                )
                for g in _items(pages, "GroupDetailList")
            }
            policies: dict[str, dict[str, Any]] = {}
            for p in _items(pages, "Policies"):
                default = next(
                    (v for v in p.get("PolicyVersionList", []) if v.get("IsDefaultVersion")), None
                )
                policies[p["Arn"]] = {
                    "name": p["PolicyName"],
                    "document": default.get("Document") if default else None,
                }
            snap = AuthorizationSnapshot(users, roles, groups, policies)
            count = len(users) + len(roles) + len(groups) + len(policies)
            notes = (
                f"{len(users)} users, {len(roles)} roles, {len(groups)} groups, "
                f"{len(policies)} managed policies."
            )
            return snap, count, notes

        return self._sourced(
            "authz",
            lambda: self.transport.paginate(
                "GetAccountAuthorizationDetails",
                ["UserDetailList", "RoleDetailList", "GroupDetailList", "Policies"],
            ),
            "aws/iam/GetAccountAuthorizationDetails.json",
            parse,
        )

    def credential_report(self) -> Sourced[CredentialReport]:
        def parse(resp: RawResponse) -> tuple[CredentialReport, int, str]:
            assert resp.source_as_of is not None
            report = parse_credential_report(resp.raw, resp.source_as_of)
            return report, len(report.rows), "Includes the <root_account> row."

        return self._sourced(
            "credential_report",
            self.transport.credential_report,
            "aws/iam/credential_report.csv",
            parse,
        )

    def access_keys(self, users: list[str]) -> Sourced[dict[str, list[AccessKey]]]:
        """iam:ListAccessKeys per user, captured as one evidence file {user: pages}."""
        names = sorted(set(users))
        key = "access_keys:" + ",".join(names)
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        bundle: dict[str, Any] = {}
        responses = [self.transport.list_access_keys(u) for u in names]
        keys: dict[str, list[AccessKey]] = {}
        for u, resp in zip(names, responses, strict=True):
            pages = json.loads(resp.raw)
            bundle[u] = pages
            keys[u] = [AccessKey(user=u, key_id=k["AccessKeyId"], status=k["Status"],
                                 created=_dt(k["CreateDate"]))  # type: ignore[arg-type]
                       for k in _items(pages, "AccessKeyMetadata")]
        first, last = responses[0] if responses else None, responses[-1] if responses else None
        now = datetime.now(UTC)
        ev = self.store.capture(
            relpath="aws/iam/ListAccessKeys.json",
            raw=json_bytes(bundle),
            source_system=self.system_name,
            adapter="aws_iam",
            call=(f"iam:ListAccessKeys UserName={{user}} for {len(names)} user(s); "
                  "responses keyed by user"),
            parameters={"users": len(names)},
            started_at=first.started_at if first else now,
            completed_at=last.completed_at if last else now,
            record_count=sum(len(v) for v in keys.values()),
            source_as_of=last.source_as_of if last else now,
            caller_identity=self.caller,
            notes=last.notes if last else "",
        )
        self.store.tag_active(ev)
        sourced: Sourced[dict[str, list[AccessKey]]] = Sourced(keys, ev)
        self._cache[key] = sourced
        return sourced

    def password_policy(self) -> Sourced[PasswordPolicy]:
        def parse(resp: RawResponse) -> tuple[PasswordPolicy, int, str]:
            body = json.loads(resp.raw)
            pp = body.get("PasswordPolicy")
            if not pp:
                return PasswordPolicy(exists=False), 0, "No password policy set (NoSuchEntity)."
            return PasswordPolicy(
                exists=True,
                minimum_length=pp.get("MinimumPasswordLength"),
                require_uppercase=bool(pp.get("RequireUppercaseCharacters")),
                require_lowercase=bool(pp.get("RequireLowercaseCharacters")),
                require_numbers=bool(pp.get("RequireNumbers")),
                require_symbols=bool(pp.get("RequireSymbols")),
                max_age_days=pp.get("MaxPasswordAge") if pp.get("ExpirePasswords") else None,
                reuse_prevention=pp.get("PasswordReusePrevention"),
                hard_expiry=bool(pp.get("HardExpiry")),
            ), 1, ""

        return self._sourced("password_policy",
                             lambda: self.transport.get_single("GetAccountPasswordPolicy"),
                             "aws/iam/GetAccountPasswordPolicy.json", parse)

    def account_summary(self) -> Sourced[dict[str, int]]:
        def parse(resp: RawResponse) -> tuple[dict[str, int], int, str]:
            m = {k: int(v) for k, v in json.loads(resp.raw).get("SummaryMap", {}).items()}
            return m, len(m), ""

        return self._sourced("account_summary",
                             lambda: self.transport.get_single("GetAccountSummary"),
                             "aws/iam/GetAccountSummary.json", parse)
