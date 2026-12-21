"""Capability protocols and the normalized records they return.

Controls depend on capabilities (an identity directory, an HR system, an
access-review source), never on a vendor. AWS IAM implements IdentityDirectory
today; Entra ID or Okta can implement the same protocol later without any
control changing.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import date, datetime
from decimal import Decimal
from typing import Any, Literal, Protocol

from itgc.ipe.models import Sourced

# --------------------------------------------------------------------------
# Identity directory
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class DirectoryUser:
    name: str
    user_id: str
    arn: str
    path: str
    created: datetime
    password_last_used: datetime | None = None


@dataclass(frozen=True)
class DirectoryRole:
    name: str
    role_id: str
    arn: str
    path: str
    created: datetime
    description: str = ""
    trust_policy: dict[str, Any] = field(default_factory=dict)

    @property
    def service_linked(self) -> bool:
        return self.path.startswith("/aws-service-role/")


@dataclass(frozen=True)
class Entitlements:
    principal_type: Literal["user", "role", "group"]
    name: str
    arn: str
    created: datetime | None
    groups: tuple[str, ...] = ()
    managed_policy_arns: tuple[str, ...] = ()
    inline_policies: dict[str, Any] = field(default_factory=dict)
    tags: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class AccessKey:
    user: str
    key_id: str
    status: str  # Active, Inactive
    created: datetime


@dataclass(frozen=True)
class AuthorizationSnapshot:
    users: dict[str, Entitlements]
    roles: dict[str, Entitlements]
    groups: dict[str, Entitlements]
    managed_policies: dict[str, dict[str, Any]]  # arn -> {"name", "document"}

    def effective_policy_names(self, user: str) -> list[str]:
        """Direct, group-inherited and inline policy names for a user."""
        ent = self.users.get(user)
        if ent is None:
            return []
        names = [self._policy_name(a) for a in ent.managed_policy_arns]
        names += [f"{p} (inline)" for p in ent.inline_policies]
        for g in ent.groups:
            gent = self.groups.get(g)
            if gent:
                names += [f"{self._policy_name(a)} (via {g})" for a in gent.managed_policy_arns]
                names += [f"{p} (inline, via {g})" for p in gent.inline_policies]
        return names

    def role_policy_names(self, role: str) -> list[str]:
        ent = self.roles.get(role)
        if ent is None:
            return []
        return [self._policy_name(a) for a in ent.managed_policy_arns] + [
            f"{p} (inline)" for p in ent.inline_policies
        ]

    def _policy_name(self, arn: str) -> str:
        meta = self.managed_policies.get(arn)
        return str(meta["name"]) if meta else arn.rsplit("/", 1)[-1]


@dataclass(frozen=True)
class CredentialStatus:
    user: str
    arn: str
    created: datetime | None
    password_enabled: bool | None  # None where the source reports not_supported (root)
    password_last_used: datetime | None
    mfa_active: bool
    access_key_1_active: bool
    access_key_1_last_rotated: datetime | None
    access_key_1_last_used: datetime | None
    access_key_2_active: bool
    access_key_2_last_rotated: datetime | None
    access_key_2_last_used: datetime | None

    @property
    def is_root(self) -> bool:
        return self.user == "<root_account>"


@dataclass(frozen=True)
class CredentialReport:
    generated_at: datetime
    rows: list[CredentialStatus]

    def users(self) -> dict[str, CredentialStatus]:
        return {r.user: r for r in self.rows if not r.is_root}


@dataclass(frozen=True)
class PasswordPolicy:
    """Account password policy; exists=False when none is set (AWS defaults apply)."""

    exists: bool
    minimum_length: int | None = None
    require_uppercase: bool = False
    require_lowercase: bool = False
    require_numbers: bool = False
    require_symbols: bool = False
    max_age_days: int | None = None
    reuse_prevention: int | None = None
    hard_expiry: bool = False


class IdentityDirectory(Protocol):
    @property
    def system_name(self) -> str: ...

    def users(self) -> Sourced[list[DirectoryUser]]: ...
    def roles(self) -> Sourced[list[DirectoryRole]]: ...
    def authorization_details(self) -> Sourced[AuthorizationSnapshot]: ...
    def credential_report(self) -> Sourced[CredentialReport]: ...
    def access_keys(self, users: list[str]) -> Sourced[dict[str, list[AccessKey]]]: ...
    def password_policy(self) -> Sourced[PasswordPolicy]: ...
    def account_summary(self) -> Sourced[dict[str, int]]: ...


# --------------------------------------------------------------------------
# HR and identity mapping
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class Employee:
    emp_id: str
    full_name: str
    email: str
    department: str
    title: str
    manager_emp_id: str | None
    hire_date: date
    termination_date: date | None
    status: str


@dataclass(frozen=True)
class IdentityLink:
    emp_id: str
    iam_user: str | None
    github_login: str | None


class HRSystem(Protocol):
    def roster(self) -> Sourced[list[Employee]]: ...


@dataclass(frozen=True)
class HeadcountRollforward:
    period_start: date
    period_end: date
    opening_headcount: int
    hires: int
    terminations: int
    closing_headcount: int


class HeadcountSource(Protocol):
    """An HR/payroll summary independent of the worker roster, used to validate it."""

    def rollforward(self) -> Sourced[list[HeadcountRollforward]]: ...


# --------------------------------------------------------------------------
# Audit log (CloudTrail today; Entra sign-in/audit logs or Okta System Log later)
# --------------------------------------------------------------------------


_IAM_REQUEST_KEYS = {"AWS::IAM::User": "userName", "AWS::IAM::Role": "roleName",
                     "AWS::IAM::Group": "groupName"}
_IAM_UNIQUE_ID = re.compile(r"^A(ROA|IDA|GPA|NPA|IPA)[A-Z0-9]{12,}$")
"""IAM unique IDs: role (AROA), user (AIDA), group (AGPA), policy (ANPA), profile (AIPA)."""


@dataclass(frozen=True)
class AuditEvent:
    event_id: str
    event_time: datetime
    event_name: str
    event_source: str
    actor: str
    read_only: bool
    resources: tuple[tuple[str, str], ...] = ()  # (type, name)
    access_key_id: str | None = None
    request_json: str = ""  # CloudTrail requestParameters, JSON (kept hashable)

    def targets(self, resource_type: str) -> list[str]:
        return [n for t, n in self.resources if t == resource_type]

    def iam_names(self, resource_type: str) -> list[str]:
        """Plain IAM user, role or group names this event acted on.

        CloudTrail lists the same principal several ways (name, ARN, unique ID such as
        AROA...), in no fixed order. The name in the request comes first; ARNs are
        reduced to names and unique IDs are dropped.
        """
        out: list[str] = []
        key = _IAM_REQUEST_KEYS.get(resource_type)
        named = self.request.get(key) if key else None
        if isinstance(named, str) and named:
            out.append(named)
        for n in self.targets(resource_type):
            if n.startswith("arn:"):
                n = n.rsplit("/", 1)[-1]
            elif _IAM_UNIQUE_ID.match(n):
                continue
            if n and n not in out:
                out.append(n)
        return out

    @property
    def request(self) -> dict[str, Any]:
        body = json.loads(self.request_json) if self.request_json else None
        return body if isinstance(body, dict) else {}


@dataclass(frozen=True)
class AuditLog:
    """Events returned for one query, plus the window the log can actually answer for."""

    query: str
    events: list[AuditEvent]
    query_start: datetime
    query_end: datetime
    coverage_start: datetime  # earliest time the source retains events for

    @property
    def covers_query(self) -> bool:
        return self.coverage_start <= self.query_start


@dataclass(frozen=True)
class ScheduledRule:
    """An EventBridge rule (default event bus) and the ARNs of its targets."""

    name: str
    arn: str
    schedule: str | None  # ScheduleExpression; None for event-pattern rules
    state: str  # ENABLED, DISABLED, ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS
    targets: tuple[str, ...]
    description: str = ""

    @property
    def enabled(self) -> bool:
        return self.state.startswith("ENABLED")


@dataclass(frozen=True)
class StateMachine:
    arn: str
    name: str
    created_at: datetime | None


JOB_FAILED_STATUSES = frozenset({"FAILED", "TIMED_OUT", "ABORTED", "PENDING_REDRIVE"})


@dataclass(frozen=True)
class JobExecution:
    """One Step Functions execution."""

    execution_arn: str
    state_machine_arn: str
    name: str
    status: str  # RUNNING, SUCCEEDED, FAILED, TIMED_OUT, ABORTED, PENDING_REDRIVE
    started_at: datetime
    stopped_at: datetime | None
    error: str = ""
    cause: str = ""

    @property
    def succeeded(self) -> bool:
        return self.status == "SUCCEEDED"


class JobScheduler(Protocol):
    def scheduled_rules(self) -> Sourced[list[ScheduledRule]]: ...
    def state_machines(self) -> Sourced[list[StateMachine]]: ...
    def recent_executions(self, state_machine_arns: list[str]
                          ) -> Sourced[list[JobExecution]]: ...


class JobHistorySource(Protocol):
    def executions(self) -> Sourced[list[JobExecution]]: ...


class AuditLogSource(Protocol):
    def identity_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]: ...
    def trail_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]: ...
    def backup_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]: ...
    def scheduler_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]: ...
    def activity_by(self, principal: str, start: datetime, end: datetime
                    ) -> Sourced[AuditLog]: ...


# --------------------------------------------------------------------------
# Code host
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class OrgMember:
    login: str
    user_id: int
    account_type: str


@dataclass(frozen=True)
class OrgSettings:
    login: str
    two_factor_required: bool | None  # None: not visible to the token (owners only)
    default_repository_permission: str | None
    members_can_create_repositories: bool | None


@dataclass(frozen=True)
class BranchSettings:
    """Raw protection settings for one branch, from both GitHub mechanisms."""

    repo: str
    branch: str
    classic_status: int  # 200 protected, 404 not protected, 403 not visible to the token
    classic: dict[str, Any] | None
    rules_status: int
    effective_rules: list[dict[str, Any]]  # GET /rules/branches/{branch}: active rules
    rulesets_status: int
    rulesets: list[dict[str, Any]]  # ruleset details, incl. enforcement and bypass_actors


@dataclass(frozen=True)
class Repository:
    name: str
    archived: bool
    default_branch: str
    topics: tuple[str, ...]


@dataclass(frozen=True)
class PullRequest:
    repo: str
    number: int
    title: str
    body: str
    author: str
    head_ref: str
    head_sha: str
    base_ref: str
    created_at: datetime
    merged_at: datetime | None
    merge_commit_sha: str | None


@dataclass(frozen=True)
class Commit:
    repo: str
    sha: str
    message: str
    author_login: str | None
    committer_login: str | None
    committed_at: datetime
    parent_count: int


@dataclass(frozen=True)
class PullDetail:
    number: int
    author: str
    head_sha: str
    merged_at: datetime | None
    merge_commit_sha: str | None
    merged_by: str | None


@dataclass(frozen=True)
class Review:
    reviewer: str
    state: str  # APPROVED, CHANGES_REQUESTED, COMMENTED, DISMISSED, PENDING
    submitted_at: datetime | None
    commit_id: str


@dataclass(frozen=True)
class CheckRun:
    name: str
    status: str  # queued, in_progress, completed
    conclusion: str | None  # success, failure, neutral, skipped, cancelled, ...
    completed_at: datetime | None
    app: str


@dataclass(frozen=True)
class Release:
    """A GitHub release of a repository."""

    repo: str
    tag: str
    name: str
    published_at: datetime | None
    draft: bool
    prerelease: bool
    author: str


class CodeHost(Protocol):
    @property
    def org(self) -> str: ...

    def org_members(self) -> Sourced[list[OrgMember]]: ...
    def org_owners(self) -> Sourced[list[OrgMember]]: ...
    def members_without_2fa(self) -> Sourced[list[OrgMember]]: ...
    def org_settings(self) -> Sourced[OrgSettings]: ...
    def branch_settings(self, repo: str, branch: str) -> Sourced[BranchSettings]: ...
    def repositories(self) -> Sourced[list[Repository]]: ...
    def closed_pulls(self, repo: str, base: str) -> Sourced[list[PullRequest]]: ...
    def branch_commits(self, repo: str, branch: str, since: datetime,
                       until: datetime) -> Sourced[list[Commit]]: ...
    def check_runs(self, repo: str, shas: list[str]) -> Sourced[dict[str, list[CheckRun]]]: ...
    def commit_pulls(self, repo: str, shas: list[str]) -> Sourced[dict[str, list[int]]]:
        """Pull request numbers associated with each commit (empty: pushed directly)."""
        ...

    def pull_details(self, repo: str, numbers: list[int]) -> Sourced[dict[int, PullDetail]]: ...
    def pull_reviews(self, repo: str, numbers: list[int]) -> Sourced[dict[int, list[Review]]]: ...
    def pull_commits(self, repo: str, numbers: list[int]) -> Sourced[dict[int, list[Commit]]]: ...

    def org_audit_log(self, start: datetime, end: datetime) -> Sourced[AuditLog]:
        """Organization audit log events in the window; resources carry the affected user."""
        ...

    def releases(self, repo: str) -> Sourced[list[Release]]: ...


# --------------------------------------------------------------------------
# Change management (client-provided ticketing export)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ChangeTicket:
    ticket_id: str
    summary: str
    change_type: str  # Standard, Normal, Emergency
    repository: str | None
    requested_by_email: str
    created_at: datetime
    approved_by_email: str | None
    approved_at: datetime | None
    status: str
    emergency_reason: str | None = None  # why the change could not wait for prior approval
    configuration_item: str | None = None  # system component changed, e.g. a schedule rule


class ChangeTicketSource(Protocol):
    def tickets(self) -> Sourced[list[ChangeTicket]]: ...


@dataclass(frozen=True)
class AccessRequest:
    request_id: str
    system: str  # AWS, GitHub
    account_name: str
    account_type: str  # human, service, external
    requested_for_email: str
    access_requested: tuple[str, ...]  # e.g. group:Engineering, policy:X, role:member
    requested_at: datetime
    approved_by_email: str | None
    approved_at: datetime | None
    status: str


class AccessRequestSource(Protocol):
    def requests(self) -> Sourced[list[AccessRequest]]: ...


# --------------------------------------------------------------------------
# Privileged access governance (client-provided registers)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class PrivilegedGrant:
    system: str  # "AWS" or "GitHub"
    principal_type: str  # user, role, owner
    principal_name: str
    justification: str
    approved_by_email: str | None
    approved_on: date | None


@dataclass(frozen=True)
class RootUseRecord:
    use_date: date
    activity: str
    ticket: str | None
    approved_by_email: str | None
    approved_on: date | None


@dataclass(frozen=True)
class DbInstance:
    identifier: str
    arn: str
    resource_id: str  # DbiResourceId, used in rds-db:connect ARNs
    cluster: str | None
    engine: str
    master_username: str
    iam_auth: bool
    log_exports: tuple[str, ...]
    parameter_group: str | None
    activity_stream: str | None  # ActivityStreamStatus
    tags: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class DbAccount:
    database: str
    db_user: str
    account_type: str  # master, service, named, shared
    privileges: tuple[str, ...]
    owner_email: str | None
    auth_method: str  # password, iam
    created: date | None
    last_login: datetime | None

    @property
    def key(self) -> str:
        return f"{self.database}/{self.db_user}"


@dataclass(frozen=True)
class Trail:
    name: str
    arn: str
    home_region: str
    multi_region: bool
    organization: bool
    log_file_validation: bool
    bucket: str
    prefix: str | None
    kms_key: str | None
    cloudwatch_log_group: str | None


@dataclass(frozen=True)
class TrailStatus:
    is_logging: bool
    latest_delivery: datetime | None
    latest_delivery_error: str | None
    start_logging: datetime | None
    stop_logging: datetime | None


@dataclass(frozen=True)
class EventSelection:
    management_events: bool
    read_write: str  # All, ReadOnly, WriteOnly, or "" when management events are excluded
    data_selectors: int


@dataclass(frozen=True)
class BucketConfig:
    bucket: str
    policy: dict[str, Any] | None
    versioning: str | None  # Enabled, Suspended, or None (never enabled)
    mfa_delete: bool
    object_lock: dict[str, Any] | None  # {"mode": ..., "days": ...} when a default rule exists
    object_lock_enabled: bool
    lifecycle_rules: list[dict[str, Any]] = field(default_factory=list)


class TrailConfigSource(Protocol):
    def trails(self) -> Sourced[list[Trail]]: ...
    def trail_names(self) -> Sourced[dict[str, str]]: ...
    def statuses(self, arns: list[str]) -> Sourced[dict[str, TrailStatus]]: ...
    def selectors(self, arns: list[str]) -> Sourced[dict[str, EventSelection]]: ...
    def bucket(self, name: str) -> Sourced[BucketConfig]: ...


class DatabaseInventory(Protocol):
    def instances(self) -> Sourced[list[DbInstance]]: ...
    def parameters(self, groups: list[str]) -> Sourced[dict[str, dict[str, str]]]: ...


class DbAccountSource(Protocol):
    def accounts(self) -> Sourced[list[DbAccount]]: ...


class PrivilegedRegisterSource(Protocol):
    def grants(self) -> Sourced[list[PrivilegedGrant]]: ...


class RootUsageLogSource(Protocol):
    def uses(self) -> Sourced[list[RootUseRecord]]: ...


class IdentityMapSource(Protocol):
    def links(self) -> Sourced[list[IdentityLink]]: ...


# --------------------------------------------------------------------------
# Access reviews
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ReviewHeader:
    review_id: str
    period_label: str
    quarter_end: date
    listing_extract_date: date
    listing_record_count: int
    reviewer_of_record_email: str
    signoff_date: date | None
    signoff_by_email: str | None


@dataclass(frozen=True)
class ReviewLine:
    review_id: str
    principal_name: str
    principal_type: Literal["user", "role"]
    owner_email: str | None
    reviewer_email: str
    decision: Literal["Retain", "Revoke"]
    decision_date: date
    removal_ticket: str | None
    removal_date: date | None
    comment: str | None


class AccessReviewSource(Protocol):
    def headers(self) -> Sourced[list[ReviewHeader]]: ...
    def lines(self) -> Sourced[list[ReviewLine]]: ...


# ---------------------------------------------------------------- operations


FAILED_BACKUP_STATES = ("FAILED", "ABORTED", "EXPIRED", "PARTIAL")


@dataclass(frozen=True)
class BackupJob:
    job_id: str
    state: str  # CREATED, PENDING, RUNNING, ABORTING, ABORTED, COMPLETED, FAILED, EXPIRED, PARTIAL
    status_message: str
    resource_arn: str
    resource_type: str
    vault: str
    plan_id: str | None  # None: on-demand backup
    rule_id: str | None
    created_at: datetime
    completed_at: datetime | None
    recovery_point_arn: str | None = None

    @property
    def failed(self) -> bool:
        return self.state in FAILED_BACKUP_STATES


@dataclass(frozen=True)
class BackupRule:
    plan_id: str
    plan_name: str
    plan_created_at: datetime | None
    rule_id: str
    rule_name: str
    schedule: str | None  # e.g. cron(0 5 ? * * *); None: on-demand / continuous only
    timezone: str
    start_window_minutes: int
    vault: str


@dataclass(frozen=True)
class BackupSelection:
    plan_id: str
    selection_id: str
    name: str
    created_at: datetime | None
    resources: tuple[str, ...]  # explicit resource ARNs
    conditional: bool  # tags, conditions, NotResources or wildcards: not resolvable to ARNs


@dataclass(frozen=True)
class RestoreJob:
    job_id: str
    status: str  # PENDING, RUNNING, COMPLETED, ABORTED, FAILED
    status_message: str
    recovery_point_arn: str
    created_resource_arn: str | None
    resource_type: str
    created_at: datetime
    completed_at: datetime | None
    testing_plan_arn: str | None  # created by an AWS Backup restore testing plan
    validation_status: str | None  # SUCCESSFUL, FAILED, TIMED_OUT, VALIDATING


@dataclass(frozen=True)
class RestoreJobs:
    """Restore jobs listed by the API, plus logged jobs fetched one by one."""

    listed: list[RestoreJob]
    described: dict[str, RestoreJob | None]  # job ID -> job, None when AWS cannot find it

    def get(self, job_id: str) -> RestoreJob | None:
        hit = next((j for j in self.listed if j.job_id == job_id), None)
        return hit or self.described.get(job_id)


class BackupService(Protocol):
    """AWS Backup API (read-only). Job history is limited to the last 30 days."""

    def recent_jobs(self) -> Sourced[list[BackupJob]]: ...
    def restore_jobs(self, also: list[str]) -> Sourced[RestoreJobs]: ...
    def rules(self) -> Sourced[list[BackupRule]]: ...
    def selections(self, plan_ids: list[str]) -> Sourced[list[BackupSelection]]: ...


class BackupReportSource(Protocol):
    """Backup job history retained by the client for the period (e.g. AWS Backup Audit
    Manager backup job reports)."""

    def jobs(self) -> Sourced[list[BackupJob]]: ...


@dataclass(frozen=True)
class Incident:
    incident_id: str
    title: str
    category: str
    priority: str | None  # P1 (highest) to P4; None if not assigned
    system: str | None
    related_ref: str | None  # job ID, resource, execution ARN ...
    opened_at: datetime
    resolved_at: datetime | None
    status: str
    root_cause: str | None
    reported_by_email: str | None
    assigned_to_email: str | None


class IncidentSource(Protocol):
    def incidents(self) -> Sourced[list[Incident]]: ...


@dataclass(frozen=True)
class RestoreTest:
    test_id: str
    resource_arn: str
    recovery_point_arn: str | None
    restore_job_id: str | None
    test_date: date
    performed_by_email: str
    result: str  # Pass, Fail
    validation_performed: str | None
    reviewed_by_email: str | None
    reviewed_at: date | None
    issue_ref: str | None


class RestoreTestLogSource(Protocol):
    def tests(self) -> Sourced[list[RestoreTest]]: ...


# --------------------------------------------------------------------------
# System implementation (client-provided project and release register)
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class ReleaseRecord:
    release_id: str
    system: str
    repository: str | None
    version: str | None
    release_type: str  # New system, Major release, Minor release
    status: str  # Planned, Live, Rolled back, Cancelled
    go_live_date: date
    uat_signed_off_by_email: str | None
    uat_signed_off_at: date | None
    go_live_approved_by_email: str | None
    go_live_approved_at: date | None
    data_conversion: bool
    conversion_validated_by_email: str | None
    conversion_validated_at: date | None
    conversion_ref: str | None


class ReleaseRegisterSource(Protocol):
    def releases(self) -> Sourced[list[ReleaseRecord]]: ...


@dataclass(frozen=True)
class MigrationEntity:
    """One entity (table or object) loaded by a data migration, as the client logged it."""

    migration_id: str
    release_id: str | None
    migration_name: str
    entity: str
    run_at: datetime
    status: str  # Completed, Failed, Rolled back
    source_system: str
    target_system: str
    source_record_count: int
    target_record_count: int
    rejected_record_count: int
    total_field: str  # amount column summed for the control total
    source_control_total: Decimal
    target_control_total: Decimal
    rejected_control_total: Decimal
    hash_field: str | None  # key column summed for the hash total
    source_hash_total: Decimal | None
    target_hash_total: Decimal | None
    rejected_hash_total: Decimal | None
    rejection_explanation: str | None
    source_extract: str | None  # extract files, relative to the log
    target_extract: str | None
    reconciled_by_email: str | None
    reconciled_at: date | None
    signed_off_by_email: str | None
    signed_off_at: date | None


class MigrationLogSource(Protocol):
    def entities(self) -> Sourced[list[MigrationEntity]]: ...

    def extract(self, relpath: str, system: str, parameters: dict[str, str]
                ) -> Sourced[list[dict[str, str]]] | None:
        """Rows of an extract file named in the log (None if it was not provided)."""
        ...
