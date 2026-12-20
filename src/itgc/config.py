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
    sources: SourceFiles = Field(default_factory=SourceFiles)
    framework_mappings: list[Path] = Field(
        default_factory=list, description="Extra framework mapping files, in addition to the "
                                          "built-in COBIT 2019 and NIST SP 800-53 Rev. 5")
    # Set by the loader, not by the YAML author.
    base_dir: Path = Field(default=Path("."), exclude=True)
    source_sha256: str = Field(default="", exclude=True)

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
