"""Builds the set of data sources for a run (live or demo)."""

from __future__ import annotations

from dataclasses import dataclass, fields
from datetime import datetime
from pathlib import Path

from itgc.adapters.aws_backup import AwsBackup
from itgc.adapters.aws_cloudtrail import CloudTrailAuditLog
from itgc.adapters.aws_iam import AwsIamDirectory, FixtureAwsTransport, LiveAwsTransport
from itgc.adapters.aws_jobs import AwsJobs
from itgc.adapters.aws_logging import CloudTrailConfig
from itgc.adapters.aws_rds import RdsInventory
from itgc.adapters.capabilities import (
    AccessRequestSource,
    AccessReviewSource,
    AuditLogSource,
    BackupReportSource,
    BackupService,
    ChangeTicketSource,
    CodeHost,
    DatabaseInventory,
    DbAccountSource,
    HeadcountSource,
    HRSystem,
    IdentityDirectory,
    IdentityMapSource,
    IncidentSource,
    JobHistorySource,
    JobScheduler,
    MigrationLogSource,
    PrivilegedRegisterSource,
    ReleaseRegisterSource,
    RestoreTestLogSource,
    RootUsageLogSource,
    TrailConfigSource,
)
from itgc.adapters.csv_reports import (
    AccessRequestCsv,
    AccessReviewCsv,
    BackupJobReportCsv,
    ChangeTicketCsv,
    CsvReport,
    DbAccountCsv,
    HeadcountCsv,
    HrCsv,
    IdentityMapCsv,
    IncidentCsv,
    JobHistoryCsv,
    MigrationLogCsv,
    PrivilegedRegisterCsv,
    ReleaseRegisterCsv,
    RestoreTestLogCsv,
    RootUsageLogCsv,
)
from itgc.adapters.github import FixtureGitHubTransport, GitHubOrg, LiveGitHubTransport
from itgc.adapters.jira import (
    JiraAccessRequestSource,
    JiraChangeTicketSource,
    JiraIncidentSource,
    LiveJiraTransport,
)
from itgc.config import RunConfig
from itgc.ipe.evidence_store import EvidenceStore


class MissingSourceError(RuntimeError):
    pass


@dataclass
class SourceBundle:
    identity: IdentityDirectory | None = None
    audit_log: AuditLogSource | None = None
    code_host: CodeHost | None = None
    hr: HRSystem | None = None
    headcount: HeadcountSource | None = None
    identity_map: IdentityMapSource | None = None
    access_reviews: AccessReviewSource | None = None
    privileged_register: PrivilegedRegisterSource | None = None
    root_usage_log: RootUsageLogSource | None = None
    change_tickets: ChangeTicketSource | None = None
    access_requests: AccessRequestSource | None = None
    databases: DatabaseInventory | None = None
    db_accounts: DbAccountSource | None = None
    trails: TrailConfigSource | None = None
    backup: BackupService | None = None
    backup_report: BackupReportSource | None = None
    incidents: IncidentSource | None = None
    restore_tests: RestoreTestLogSource | None = None
    jobs: JobScheduler | None = None
    job_history: JobHistorySource | None = None
    release_register: ReleaseRegisterSource | None = None
    migration_log: MigrationLogSource | None = None
    data_as_of: datetime | None = None
    """Demo only: when the bundled snapshot was taken. Live runs leave it None."""

    def require(self, names: tuple[str, ...], control_id: str) -> None:
        known = {f.name for f in fields(self)}
        missing = [n for n in names if n not in known or getattr(self, n) is None]
        if missing:
            raise MissingSourceError(
                f"{control_id} needs source(s) {', '.join(missing)}; "
                "configure them under `sources:`, `aws:`, `github:` or `jira:` in the config file"
            )


def _csv(cfg: RunConfig, p: Path | None, store: EvidenceStore, rel: str) -> CsvReport | None:
    path = cfg.resolve(p)
    return CsvReport(path, store, rel) if path else None


def _change_tickets(cfg: RunConfig, store: EvidenceStore, csv: CsvReport | None, *,
                    demo: bool) -> ChangeTicketSource | None:
    jc = cfg.jira.change_tickets
    if jc is None or demo:
        return ChangeTicketCsv(csv) if csv else None
    assert cfg.jira.url
    return JiraChangeTicketSource(
        LiveJiraTransport(cfg.jira.url), store, cfg.jira.url, jc, cfg.period,
        _csv(cfg, jc.account_emails, store, "client/jira_account_emails.csv"))


def _access_requests(cfg: RunConfig, store: EvidenceStore, csv: CsvReport | None, *,
                     demo: bool) -> AccessRequestSource | None:
    ja = cfg.jira.access_requests
    if ja is None or demo:
        return AccessRequestCsv(csv) if csv else None
    assert cfg.jira.url
    return JiraAccessRequestSource(
        LiveJiraTransport(cfg.jira.url), store, cfg.jira.url, ja, cfg.period,
        _csv(cfg, ja.account_emails, store, "client/jira_account_emails_access.csv"))


def _incidents(cfg: RunConfig, store: EvidenceStore, csv: CsvReport | None, *,
               demo: bool) -> IncidentSource | None:
    ji = cfg.jira.incidents
    if ji is None or demo:
        return IncidentCsv(csv) if csv else None
    assert cfg.jira.url
    return JiraIncidentSource(
        LiveJiraTransport(cfg.jira.url), store, cfg.jira.url, ji, cfg.period,
        _csv(cfg, ji.account_emails, store, "client/jira_account_emails_incidents.csv"))


def build_sources(cfg: RunConfig, store: EvidenceStore, *, demo: bool) -> SourceBundle:
    aws: FixtureAwsTransport | LiveAwsTransport
    gh: FixtureGitHubTransport | LiveGitHubTransport | None = None
    if demo:
        aws = FixtureAwsTransport(cfg.base_dir / "aws")
        gh = FixtureGitHubTransport(cfg.base_dir / "github")
    else:
        aws = LiveAwsTransport(cfg.aws.profile, cfg.aws.region)
        if cfg.github.org:
            gh = LiveGitHubTransport()
    s = cfg.sources
    hr = _csv(cfg, s.hr_roster, store, "client/hr_roster.csv")
    hc = _csv(cfg, s.hr_headcount_rollforward, store, "client/hr_headcount_rollforward.csv")
    idmap = _csv(cfg, s.identity_map, store, "client/identity_map.csv")
    rh = _csv(cfg, s.access_review_header, store, "client/access_review_header.csv")
    rl = _csv(cfg, s.access_review_lines, store, "client/access_review_lines.csv")
    pr = _csv(cfg, s.privileged_access_register, store, "client/privileged_access_register.csv")
    ru = _csv(cfg, s.root_usage_log, store, "client/root_usage_log.csv")
    ct = _csv(cfg, s.change_tickets, store, "client/change_tickets.csv")
    ar = _csv(cfg, s.access_requests, store, "client/access_requests.csv")
    db = _csv(cfg, s.db_accounts, store, "client/db_accounts.csv")
    bj = _csv(cfg, s.backup_job_report, store, "client/backup_job_report.csv")
    inc = _csv(cfg, s.incidents, store, "client/incidents.csv")
    rt = _csv(cfg, s.restore_test_log, store, "client/restore_test_log.csv")
    jh = _csv(cfg, s.job_execution_history, store, "client/job_execution_history.csv")
    rr = _csv(cfg, s.release_register, store, "client/release_register.csv")
    ml = _csv(cfg, s.migration_log, store, "client/migration_log.csv")
    directory = AwsIamDirectory(aws, store)
    return SourceBundle(
        identity=directory,
        audit_log=CloudTrailAuditLog(aws, store, directory.caller),
        code_host=GitHubOrg(gh, store, cfg.github.org) if gh and cfg.github.org else None,
        hr=HrCsv(hr) if hr else None,
        headcount=HeadcountCsv(hc) if hc else None,
        identity_map=IdentityMapCsv(idmap) if idmap else None,
        access_reviews=AccessReviewCsv(rh, rl) if rh and rl else None,
        privileged_register=PrivilegedRegisterCsv(pr) if pr else None,
        root_usage_log=RootUsageLogCsv(ru) if ru else None,
        change_tickets=_change_tickets(cfg, store, ct, demo=demo),
        access_requests=_access_requests(cfg, store, ar, demo=demo),
        databases=RdsInventory(aws, store, directory.caller, cfg.aws.region),
        db_accounts=DbAccountCsv(db) if db else None,
        trails=CloudTrailConfig(aws, store, directory.caller, cfg.aws.region),
        backup=AwsBackup(aws, store, directory.caller, cfg.aws.region),
        backup_report=BackupJobReportCsv(bj) if bj else None,
        incidents=_incidents(cfg, store, inc, demo=demo),
        restore_tests=RestoreTestLogCsv(rt) if rt else None,
        jobs=AwsJobs(aws, store, directory.caller, cfg.aws.region),
        job_history=JobHistoryCsv(jh) if jh else None,
        release_register=ReleaseRegisterCsv(rr) if rr else None,
        migration_log=MigrationLogCsv(ml) if ml else None,
        data_as_of=aws.captured_at if isinstance(aws, FixtureAwsTransport) else None,
    )
