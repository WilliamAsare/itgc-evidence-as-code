"""Run configuration.

Everything that an auditor would set per engagement lives here: the entity,
the audit period, SLAs, sample sizes, the selection seed and source locations.
Nothing period- or entity-specific is hardcoded in controls or the engine.
"""

from __future__ import annotations

import hashlib
from datetime import date
from decimal import Decimal
from importlib import resources
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator

Frequency = Literal[
    "annual", "quarterly", "monthly", "weekly", "daily", "recurring", "continuous"
]

DEFAULT_SAMPLE_SIZES: dict[str, int] = {
    "annual": 1,
    "quarterly": 2,
    "monthly": 2,
    "weekly": 5,
    "daily": 20,
    "recurring": 25,
}


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AuditPeriod(_Strict):
    start: date
    end: date
    label: str = Field(description="How the period is referred to in workpapers, e.g. FY2026")

    @model_validator(mode="after")
    def _ordered(self) -> AuditPeriod:
        if self.end < self.start:
            raise ValueError("audit period end is before start")
        return self

    def contains(self, d: date) -> bool:
        return self.start <= d <= self.end


class SamplingConfig(_Strict):
    seed: int = Field(description="Documented seed; selection is reproducible from it")
    sizes: dict[str, int] = Field(default_factory=lambda: dict(DEFAULT_SAMPLE_SIZES))


class SLAConfig(_Strict):
    access_review_signoff_days: int = Field(
        30, description="Calendar days after quarter end by which the review must be signed off"
    )
    access_review_removal_business_days: int = Field(
        5, description="Business days from reviewer decision to removal of flagged access"
    )
    termination_removal_business_days: int = 1
    backup_failure_resolution_business_days: int = Field(
        2, description="Business days after a failed or missed backup by which the incident "
                       "must be resolved and a backup must have succeeded (OP-01)")
    job_failure_resolution_business_days: int = Field(
        1, description="Business days after a failed or missed scheduled job run by which the "
                       "incident must be resolved and the job must have run successfully "
                       "(OP-03)")
    emergency_change_approval_business_days: int = Field(
        2, description="Business days after deployment by which an emergency change, or a "
                       "change deployed without approval, must be approved (CM-04)")


class ProvisioningConfig(_Strict):
    authorized_approvers: list[str] = Field(
        default_factory=list,
        description="Emails of system owners who may approve access in addition to the "
                    "requester's line manager (service accounts need one of these)",
    )
    grant_window_days: int = Field(
        7, description="Days after account creation in which grants count as provisioning"
    )


class CredentialPolicy(_Strict):
    access_key_max_age_days: int = Field(90, description="Rotate access keys at least this often")
    unused_credential_days: int = Field(
        45, description="Disable access keys not used for this many days (CIS AWS 1.12)"
    )
    owner_tag: str = Field("owner", description="IAM tag naming the owner of a non-human user")
    credential_report_max_age_hours: int = Field(
        4, description="Credential report must be generated within this many hours of extraction"
    )


class AuthenticationPolicy(_Strict):
    """The entity's authentication standard (AC-06 compares system settings to it)."""

    password_min_length: int = Field(14, description="Minimum password length")
    require_uppercase: bool = True
    require_lowercase: bool = True
    require_numbers: bool = True
    require_symbols: bool = True
    password_max_age_days: int | None = Field(
        None, description="Maximum password age; null when the policy does not require rotation")
    password_reuse_prevention: int | None = Field(
        None, description="Previous passwords that cannot be reused; null when not required")
    require_mfa: bool = Field(True, description="MFA for root and every console user")
    require_github_2fa: bool = Field(True, description="GitHub organization requires 2FA")


class RestoreTestPolicy(_Strict):
    frequency_months: int = Field(
        3, description="Each backed-up resource must have a restore test in every window of "
                       "this many months, counted from the period start (OP-02)")
    review_business_days: int = Field(
        10, description="Business days after the test by which the result must be reviewed")


class IncidentPolicy(_Strict):
    resolution_business_days: dict[str, int] = Field(
        default_factory=lambda: {"P1": 1, "P2": 3, "P3": 5, "P4": 10},
        description="Business days from opening by which an incident of each priority must "
                    "be resolved (OP-05)")
    root_cause_priorities: list[str] = Field(
        default_factory=lambda: ["P1", "P2"],
        description="Priorities that need a documented root cause (OP-05)")
    financial_systems: list[str] = Field(
        default_factory=list,
        description="Systems whose incidents are in scope (OP-05). Empty: every incident is "
                    "in scope")
    other_systems: list[str] = Field(
        default_factory=list,
        description="Systems agreed with management as not affecting financial reporting")


class ReleasePolicy(_Strict):
    go_live_approvers: list[str] = Field(
        default_factory=list,
        description="Emails of people authorized to approve go-live (SD-01). Empty: any "
                    "named approver")
    it_departments: list[str] = Field(
        default_factory=lambda: ["Engineering", "IT", "Data", "Security"],
        description="HR departments that are not business users: their UAT sign-off does "
                    "not count (SD-01)")
    date_tolerance_days: int = Field(
        3, description="Days the register go-live date may differ from the GitHub release "
                       "date (SD-01)")
    control_total_tolerance: Decimal = Field(
        Decimal("0.00"), description="Largest difference allowed between source and target "
                                     "control totals after rejected records (SD-02)")


class LoggingPolicy(_Strict):
    """The entity's audit logging standard (AC-09)."""

    log_retention_days: int = Field(365, description="Keep CloudTrail log files at least this long")
    max_delivery_lag_hours: int = Field(
        24, description="Latest CloudTrail delivery must be this recent at extraction")


class AwsConfig(_Strict):
    profile: str | None = None
    region: str = "us-east-1"
    production_tag: str = Field(
        "environment=production",
        description="Tag (key=value) marking production RDS databases (AC-07)")


class GitHubConfig(_Strict):
    org: str | None = None
    production_repos: list[str] = Field(default_factory=list)
    production_branch: str = "main"
    production_topic: str = Field(
        "production",
        description="Repository topic marking production code; used to check repository scope",
    )
    required_approvals: int = Field(
        1, description="Approving reviews branch protection must require (CM-03)")
    require_stale_review_dismissal: bool = Field(
        True, description="Protection must dismiss approvals when new commits are pushed, or "
                          "require approval of the last push (CM-03)")


CHANGE_TYPES = ("Standard", "Normal", "Emergency")
CHANGE_STATUSES = ("Open", "Approved", "Implemented", "Closed", "Rejected", "Cancelled")


class JiraChangeFields(_Strict):
    """Jira field IDs that hold the change ticket attributes (e.g. customfield_10042)."""

    change_type: str = Field("issuetype", description="Field holding Standard/Normal/Emergency")
    repository: str | None = Field(
        "components", description="Field naming the repository changed (CM-04)")
    emergency_reason: str | None = Field(
        None, description="Field with the reason an emergency change could not wait (CM-04)")
    configuration_item: str | None = Field(
        None, description="Field naming the system component changed, e.g. a schedule rule "
                          "(OP-04)")


class JiraApproval(_Strict):
    """Where approval is recorded.

    transition (default): approval is the first move of the ticket into one of
    `statuses`; the approver is the person who made it and the time comes from the
    issue history, which users cannot edit. fields: approver and time are read from
    two fields (a user picker and a date-time field).
    """

    method: Literal["transition", "fields"] = "transition"
    statuses: list[str] = Field(default_factory=lambda: ["Approved"])
    approver_field: str | None = None
    approved_at_field: str | None = None

    @model_validator(mode="after")
    def _complete(self) -> JiraApproval:
        if self.method == "transition" and not self.statuses:
            raise ValueError("jira approval: transition method needs at least one status")
        if self.method == "fields" and not (self.approver_field and self.approved_at_field):
            raise ValueError("jira approval: fields method needs approver_field and "
                             "approved_at_field")
        return self


def _check_map(name: str, mapping: dict[str, str], allowed: tuple[str, ...]) -> None:
    bad = sorted({v for v in mapping.values() if v not in allowed})
    if bad:
        raise ValueError(f"jira {name} map to unknown value(s) {bad}; use {', '.join(allowed)}")


class JiraIssueExtract(_Strict):
    """What every Jira extraction shares: which issues, and how approval is recorded."""

    projects: list[str] = Field(min_length=1, description="Jira project keys, e.g. [CHG]")
    jql: str | None = Field(None, description="Extra JQL filter, ANDed, e.g. issuetype = Change")
    created_lookback_days: int = Field(
        90, ge=0, description="Also extract issues created this many days before the period "
                              "(work done in the period is often requested earlier)")
    created_lookahead_days: int = Field(
        30, ge=0, description="... and this many days after it (retrospective tickets)")
    statuses: dict[str, str] = Field(
        default_factory=dict,
        description="Jira status name -> the tool's status. Every status found must be mapped.")
    account_emails: Path | None = Field(
        None, description="Client-provided CSV (account_id,email) for users whose Jira email "
                          "is hidden; relative to the config file")


class JiraApprovedExtract(JiraIssueExtract):
    """An extraction whose records carry an approval (change tickets, access requests)."""

    approval: JiraApproval = Field(default_factory=lambda: JiraApproval.model_validate({}))


class JiraChangeTickets(JiraApprovedExtract):
    fields: JiraChangeFields = Field(
        default_factory=lambda: JiraChangeFields.model_validate({}))
    change_types: dict[str, str] = Field(
        default_factory=lambda: {t: t for t in CHANGE_TYPES},
        description="Jira change type value -> Standard, Normal or Emergency")

    @model_validator(mode="after")
    def _targets(self) -> JiraChangeTickets:
        _check_map("change_types", self.change_types, CHANGE_TYPES)
        _check_map("statuses", self.statuses, CHANGE_STATUSES)
        return self


ACCESS_SYSTEMS = ("AWS", "GitHub")
ACCOUNT_TYPES = ("human", "service", "external")
REQUEST_STATUSES = ("Open", "Approved", "Fulfilled", "Closed", "Rejected", "Cancelled")


class JiraAccessFields(_Strict):
    """Jira field IDs that hold the access request attributes (AC-04)."""

    system: str = Field(description="Field naming the system: AWS or GitHub")
    account_name: str = Field(description="Field with the account name, e.g. IAM user or "
                                          "GitHub login")
    account_type: str = Field(description="Field with human, service or external")
    access_requested: str = Field(
        description="Field with the entitlements approved, e.g. group:Engineering. A "
                    "multi-select or labels field, or text separated by ; or new lines")
    requested_for: str = Field(
        "reporter", description="User field for the person the access is for")


class JiraAccessRequests(JiraApprovedExtract):
    fields: JiraAccessFields
    systems: dict[str, str] = Field(
        default_factory=lambda: {s: s for s in ACCESS_SYSTEMS},
        description="Jira system value -> AWS or GitHub")
    account_types: dict[str, str] = Field(
        default_factory=lambda: {t: t for t in ACCOUNT_TYPES},
        description="Jira account type value -> human, service or external")

    @model_validator(mode="after")
    def _targets(self) -> JiraAccessRequests:
        _check_map("systems", self.systems, ACCESS_SYSTEMS)
        _check_map("account_types", self.account_types, ACCOUNT_TYPES)
        _check_map("statuses", self.statuses, REQUEST_STATUSES)
        return self


INCIDENT_STATUSES = ("Open", "In Progress", "Resolved", "Closed", "Cancelled")
PRIORITIES = ("P1", "P2", "P3", "P4")


class JiraIncidentFields(_Strict):
    """Jira field IDs that hold the incident attributes (OP-01, OP-02, OP-03, OP-05)."""

    category: str = Field("issuetype", description="Field with the incident category")
    priority: str = Field("priority", description="Field with the priority (mapped to P1-P4)")
    system: str | None = Field(
        None, description="Field naming the affected system (OP-05 financial system scope)")
    related_ref: str | None = Field(
        None, description="Field with the related job, resource or execution (OP-01, OP-03)")
    root_cause: str | None = Field(None, description="Field with the documented root cause")
    resolved_at: str = Field(
        "resolutiondate", description="Date-time field with the resolution time; Jira sets "
                                      "resolutiondate itself when a resolution is set")
    reported_by: str = Field("reporter", description="User field for who reported it")
    assigned_to: str = Field("assignee", description="User field for who it is assigned to")


class JiraIncidents(JiraIssueExtract):
    fields: JiraIncidentFields = Field(
        default_factory=lambda: JiraIncidentFields.model_validate({}))
    priorities: dict[str, str] = Field(
        default_factory=lambda: {"Highest": "P1", "High": "P2", "Medium": "P3", "Low": "P4"},
        description="Jira priority name -> P1 to P4. A blank priority is kept as unassigned.")

    @model_validator(mode="after")
    def _targets(self) -> JiraIncidents:
        _check_map("priorities", self.priorities, PRIORITIES)
        _check_map("statuses", self.statuses, INCIDENT_STATUSES)
        return self


class JiraConfig(_Strict):
    """Jira Cloud. Credentials come from JIRA_EMAIL and JIRA_API_TOKEN, never from here."""

    url: str | None = Field(None, description="Site URL, e.g. https://example.atlassian.net")
    change_tickets: JiraChangeTickets | None = None
    access_requests: JiraAccessRequests | None = None
    incidents: JiraIncidents | None = None

    @model_validator(mode="after")
    def _url(self) -> JiraConfig:
        if (self.change_tickets or self.access_requests or self.incidents) and not self.url:
            raise ValueError("jira.url is required when a Jira source is configured")
        if self.url and not self.url.startswith("https://"):
            raise ValueError("jira.url must start with https://")
        return self


class SourceFiles(_Strict):
    """Client-provided reports (IPE). Relative paths resolve against the config file."""

    hr_roster: Path | None = None
    hr_headcount_rollforward: Path | None = None
    identity_map: Path | None = None
    access_review_header: Path | None = None
    access_review_lines: Path | None = None
    privileged_access_register: Path | None = None
    root_usage_log: Path | None = None
    change_tickets: Path | None = None
    access_requests: Path | None = None
    db_accounts: Path | None = None
    backup_job_report: Path | None = None
    incidents: Path | None = None
    restore_test_log: Path | None = None
    job_execution_history: Path | None = None
    release_register: Path | None = None
    migration_log: Path | None = None


class EngagementInfo(_Strict):
    entity: str
    prepared_by: str = "ITGC Evidence-as-Code (automated)"


class RunConfig(_Strict):
    engagement: EngagementInfo
    period: AuditPeriod
    sampling: SamplingConfig
    sla: SLAConfig = Field(default_factory=lambda: SLAConfig.model_validate({}))
    provisioning: ProvisioningConfig = Field(
        default_factory=lambda: ProvisioningConfig.model_validate({}))
    credential_policy: CredentialPolicy = Field(
        default_factory=lambda: CredentialPolicy.model_validate({}))
    authentication: AuthenticationPolicy = Field(
        default_factory=lambda: AuthenticationPolicy.model_validate({}))
    restore_testing: RestoreTestPolicy = Field(
        default_factory=lambda: RestoreTestPolicy.model_validate({}))
    incident_management: IncidentPolicy = Field(
        default_factory=lambda: IncidentPolicy.model_validate({}))
    release_management: ReleasePolicy = Field(
        default_factory=lambda: ReleasePolicy.model_validate({}))
    audit_logging: LoggingPolicy = Field(
        default_factory=lambda: LoggingPolicy.model_validate({}))
    holidays: list[date] = Field(default_factory=list)
    aws: AwsConfig = Field(default_factory=AwsConfig)
    github: GitHubConfig = Field(default_factory=GitHubConfig)
    jira: JiraConfig = Field(default_factory=JiraConfig)
    sources: SourceFiles = Field(default_factory=SourceFiles)
    change_ticket_keys: list[str] | None = Field(
        None, description="Ticket key prefixes searched for in pull request titles, branches "
                          "and commit messages (CHG finds CHG-123). Default: the Jira "
                          "projects if Jira is configured, else CHG")
    framework_mappings: list[Path] = Field(
        default_factory=list, description="Extra framework mapping files, in addition to the "
                                          "built-in COBIT 2019 and NIST SP 800-53 Rev. 5")
    # Set by the loader, not by the YAML author.
    base_dir: Path = Field(default=Path("."), exclude=True)
    source_sha256: str = Field(default="", exclude=True)

    @model_validator(mode="after")
    def _one_ticket_source(self) -> RunConfig:
        if self.jira.change_tickets and self.sources.change_tickets:
            raise ValueError("change tickets are configured twice: choose sources.change_tickets "
                             "(CSV export) or jira.change_tickets, not both")
        if self.jira.access_requests and self.sources.access_requests:
            raise ValueError("access requests are configured twice: choose "
                             "sources.access_requests (CSV export) or jira.access_requests, "
                             "not both")
        if self.jira.incidents and self.sources.incidents:
            raise ValueError("incidents are configured twice: choose sources.incidents (CSV "
                             "export) or jira.incidents, not both")
        return self

    def ticket_key_prefixes(self) -> list[str]:
        if self.change_ticket_keys:
            return list(self.change_ticket_keys)
        if self.jira.change_tickets:
            return list(self.jira.change_tickets.projects)
        return ["CHG"]

    def resolve(self, p: Path | None) -> Path | None:
        if p is None:
            return None
        return p if p.is_absolute() else (self.base_dir / p).resolve()

    def sample_size(self, frequency: str) -> int:
        try:
            return self.sampling.sizes[frequency]
        except KeyError as exc:
            raise KeyError(f"no sample size configured for frequency {frequency!r}") from exc


def load_config(path: Path) -> RunConfig:
    raw = path.read_bytes()
    data = yaml.safe_load(raw)
    cfg = RunConfig.model_validate(data)
    return cfg.model_copy(
        update={"base_dir": path.parent.resolve(), "source_sha256": hashlib.sha256(raw).hexdigest()}
    )


def demo_data_dir() -> Path:
    return Path(str(resources.files("itgc") / "data" / "demo"))


def load_demo_config() -> RunConfig:
    return load_config(demo_data_dir() / "itgc.demo.yaml")
