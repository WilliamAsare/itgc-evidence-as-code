"""Client-provided reports (HR, identity map, access review sign-offs).

These are IPE in the classic sense: reports the entity produces and hands to
the auditor. Each file may carry a sidecar `<file>.meta.yaml` documenting how
it was produced (report name, system, parameters, who ran it and when). The
file is copied byte-for-byte into the evidence store and hashed before parsing.
Rows are validated strictly; a malformed row fails the run with its line number.
"""

from __future__ import annotations

import csv
import io
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal
from pathlib import Path
from typing import Annotated, Any, Literal, TypeVar

import yaml
from pydantic import BaseModel, BeforeValidator, ConfigDict, ValidationError

from itgc.adapters.capabilities import (
    AccessRequest,
    BackupJob,
    ChangeTicket,
    DbAccount,
    Employee,
    HeadcountRollforward,
    IdentityLink,
    Incident,
    JobExecution,
    MigrationEntity,
    PrivilegedGrant,
    ReleaseRecord,
    RestoreTest,
    ReviewHeader,
    ReviewLine,
    RootUseRecord,
)
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import Sourced


def _blank_to_none(v: Any) -> Any:
    return None if isinstance(v, str) and v.strip() == "" else v


Opt = Annotated[Any, BeforeValidator(_blank_to_none)]
OptStr = Annotated[str | None, BeforeValidator(_blank_to_none)]
OptDate = Annotated[date | None, BeforeValidator(_blank_to_none)]
OptDecimal = Annotated[Decimal | None, BeforeValidator(_blank_to_none)]
OptPriority = Annotated[Literal["P1", "P2", "P3", "P4"] | None, BeforeValidator(_blank_to_none)]


class _Row(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class EmployeeRow(_Row):
    emp_id: str
    full_name: str
    email: str
    department: str
    title: str
    manager_emp_id: OptStr = None
    hire_date: date
    termination_date: OptDate = None
    status: Literal["Active", "Terminated", "Leave"]


class IdentityLinkRow(_Row):
    emp_id: str
    iam_user: OptStr = None
    github_login: OptStr = None


class ReviewHeaderRow(_Row):
    review_id: str
    period_label: str
    quarter_end: date
    listing_extract_date: date
    listing_record_count: int
    reviewer_of_record_email: str
    signoff_date: OptDate = None
    signoff_by_email: OptStr = None


class ReviewLineRow(_Row):
    review_id: str
    principal_name: str
    principal_type: Literal["user", "role"]
    owner_email: OptStr = None
    reviewer_email: str
    decision: Literal["Retain", "Revoke"]
    decision_date: date
    removal_ticket: OptStr = None
    removal_date: OptDate = None
    comment: OptStr = None


class HeadcountRow(_Row):
    period_start: date
    period_end: date
    opening_headcount: int
    hires: int
    terminations: int
    closing_headcount: int


class PrivilegedGrantRow(_Row):
    system: Literal["AWS", "GitHub", "AWS RDS", "Database"]
    principal_type: Literal["user", "role", "owner", "db_user"]
    principal_name: str
    justification: str
    approved_by_email: OptStr = None
    approved_on: OptDate = None


class RootUseRow(_Row):
    use_date: date
    activity: str
    ticket: OptStr = None
    approved_by_email: OptStr = None
    approved_on: OptDate = None


def _utc(v: Any) -> Any:
    v = _blank_to_none(v)
    if isinstance(v, str):
        v = datetime.fromisoformat(v.replace("Z", "+00:00"))
    if isinstance(v, datetime) and v.tzinfo is None:
        v = v.replace(tzinfo=UTC)  # ticketing exports are documented as UTC
    return v


UtcDatetime = Annotated[datetime, BeforeValidator(_utc)]
OptUtcDatetime = Annotated[datetime | None, BeforeValidator(_utc)]


class ChangeTicketRow(_Row):
    ticket_id: str
    summary: str
    change_type: Literal["Standard", "Normal", "Emergency"]
    repository: OptStr = None
    requested_by_email: str
    created_at: UtcDatetime
    approved_by_email: OptStr = None
    approved_at: OptUtcDatetime = None
    status: Literal["Open", "Approved", "Implemented", "Closed", "Rejected", "Cancelled"]
    emergency_reason: OptStr = None  # optional column
    configuration_item: OptStr = None  # optional column


class AccessRequestRow(_Row):
    request_id: str
    system: Literal["AWS", "GitHub"]
    account_name: str
    account_type: Literal["human", "service", "external"]
    requested_for_email: str
    access_requested: str  # semicolon-separated entitlements
    requested_at: UtcDatetime
    approved_by_email: OptStr = None
    approved_at: OptUtcDatetime = None
    status: Literal["Open", "Approved", "Fulfilled", "Closed", "Rejected", "Cancelled"]


class BackupJobRow(_Row):
    backup_job_id: str
    state: Literal["CREATED", "PENDING", "RUNNING", "ABORTING", "ABORTED", "COMPLETED",
                   "FAILED", "EXPIRED", "PARTIAL"]
    status_message: OptStr = None
    resource_arn: str
    resource_type: str
    backup_vault_name: str
    backup_plan_id: OptStr = None
    backup_rule_id: OptStr = None
    creation_date: UtcDatetime
    completion_date: OptUtcDatetime = None
    recovery_point_arn: OptStr = None  # optional column


class JobExecutionRow(_Row):
    execution_arn: str
    state_machine_arn: str
    name: str
    status: Literal["RUNNING", "SUCCEEDED", "FAILED", "TIMED_OUT", "ABORTED",
                    "PENDING_REDRIVE"]
    start_date: UtcDatetime
    stop_date: OptUtcDatetime = None
    error: OptStr = None
    cause: OptStr = None


class ReleaseRow(_Row):
    release_id: str
    system: str
    repository: OptStr = None
    version: OptStr = None
    release_type: Literal["New system", "Major release", "Minor release"]
    status: Literal["Planned", "Live", "Rolled back", "Cancelled"]
    go_live_date: date
    uat_signed_off_by_email: OptStr = None
    uat_signed_off_at: OptDate = None
    go_live_approved_by_email: OptStr = None
    go_live_approved_at: OptDate = None
    data_conversion: Literal["Yes", "No"]
    conversion_validated_by_email: OptStr = None
    conversion_validated_at: OptDate = None
    conversion_ref: OptStr = None


class MigrationRow(_Row):
    migration_id: str
    release_id: OptStr = None
    migration_name: str
    entity: str
    run_at: UtcDatetime
    status: Literal["Completed", "Failed", "Rolled back"]
    source_system: str
    target_system: str
    source_record_count: int
    target_record_count: int
    rejected_record_count: int
    total_field: str
    source_control_total: Decimal
    target_control_total: Decimal
    rejected_control_total: Decimal
    hash_field: OptStr = None
    source_hash_total: OptDecimal = None
    target_hash_total: OptDecimal = None
    rejected_hash_total: OptDecimal = None
    rejection_explanation: OptStr = None
    source_extract: OptStr = None
    target_extract: OptStr = None
    reconciled_by_email: OptStr = None
    reconciled_at: OptDate = None
    signed_off_by_email: OptStr = None
    signed_off_at: OptDate = None


class RestoreTestRow(_Row):
    test_id: str
    resource_arn: str
    recovery_point_arn: OptStr = None
    restore_job_id: OptStr = None
    test_date: date
    performed_by_email: str
    result: Literal["Pass", "Fail"]
    validation_performed: OptStr = None
    reviewed_by_email: OptStr = None
    reviewed_at: OptDate = None
    issue_ref: OptStr = None


class IncidentRow(_Row):
    incident_id: str
    title: str
    category: str
    priority: OptPriority = None
    system: OptStr = None
    related_ref: OptStr = None
    opened_at: UtcDatetime
    resolved_at: OptUtcDatetime = None
    status: Literal["Open", "In Progress", "Resolved", "Closed", "Cancelled"]
    root_cause: OptStr = None
    reported_by_email: OptStr = None
    assigned_to_email: OptStr = None


class ReportFormatError(ValueError):
    pass


R = TypeVar("R", bound=_Row)

OPTIONAL_COLUMNS = {"emergency_reason", "recovery_point_arn", "configuration_item"}
"""Columns a client export may omit; every other column must be present."""


def parse_rows(raw: bytes, model: type[R], source: str) -> list[R]:
    reader = csv.DictReader(io.StringIO(raw.decode("utf-8-sig")))
    expected = set(model.model_fields)
    optional = {n for n, f in model.model_fields.items() if not f.is_required()
                and n in OPTIONAL_COLUMNS}
    got = set(reader.fieldnames or [])
    if not (expected - optional <= got <= expected):
        raise ReportFormatError(
            f"{source}: columns {sorted(got)} do not match expected {sorted(expected)}"
            + (f" (optional: {sorted(optional)})" if optional else "")
        )
    rows: list[R] = []
    for lineno, r in enumerate(reader, start=2):
        try:
            rows.append(model.model_validate(r))
        except ValidationError as exc:
            raise ReportFormatError(f"{source} line {lineno}: {exc}") from exc
    return rows


class DbAccountRow(_Row):
    database: str
    db_user: str
    account_type: Literal["master", "service", "named", "shared"]
    privileges: str  # semicolon-separated grants and roles
    owner_email: OptStr = None
    auth_method: Literal["password", "iam"]
    created: OptDate = None
    last_login: OptUtcDatetime = None


@dataclass
class ReportMeta:
    report_name: str
    source_system: str
    parameters: dict[str, Any]
    generated_by: str | None
    generated_at: datetime | None
    provided_by: str | None

    @classmethod
    def load(cls, path: Path) -> ReportMeta:
        sidecar = path.with_name(path.name + ".meta.yaml")
        if not sidecar.exists():
            return cls(path.name, "Client-provided file (no report metadata supplied)", {}, None,
                       None, None)
        m = yaml.safe_load(sidecar.read_text(encoding="utf-8")) or {}
        gen = m.get("generated_at")
        gen_dt = None
        if gen is not None:
            gen_dt = gen if isinstance(gen, datetime) else datetime.fromisoformat(str(gen))
            gen_dt = gen_dt if gen_dt.tzinfo else gen_dt.replace(tzinfo=UTC)
        return cls(
            report_name=m.get("report_name", path.name),
            source_system=m.get("source_system", "Client-provided file"),
            parameters=m.get("parameters", {}) or {},
            generated_by=m.get("generated_by"),
            generated_at=gen_dt,
            provided_by=m.get("provided_by"),
        )


@dataclass
class CsvReport:
    path: Path
    store: EvidenceStore
    evidence_relpath: str
    _cache: dict[str, Sourced[Any]] = field(default_factory=dict)

    def load(self, model: type[R]) -> Sourced[list[R]]:
        if "rows" in self._cache:
            hit = self._cache["rows"]
            self.store.tag_active(hit.evidence)
            return hit
        if not self.path.exists():
            raise FileNotFoundError(f"source report not found: {self.path}")
        started = datetime.now(UTC)
        raw = self.path.read_bytes()
        meta = ReportMeta.load(self.path)
        rows = parse_rows(raw, model, self.path.name)
        ev = self.store.capture(
            relpath=self.evidence_relpath,
            raw=raw,
            source_system=meta.source_system,
            adapter="csv_report",
            call=f'Client-provided report "{meta.report_name}" ({self.path.name})',
            parameters=meta.parameters,
            started_at=started,
            completed_at=datetime.now(UTC),
            record_count=len(rows),
            source_as_of=meta.generated_at,
            caller_identity=meta.generated_by,
            provided_by=meta.provided_by,
            notes="DEMO: synthetic report." if self.store.mode == "demo" else "",
        )
        self.store.tag_active(ev)
        sourced: Sourced[list[R]] = Sourced(rows, ev)
        self._cache["rows"] = sourced
        return sourced


def _convert(sourced: Sourced[list[Any]], fn: Any) -> Sourced[list[Any]]:
    return Sourced([fn(r) for r in sourced.value], sourced.evidence)


@dataclass
class HrCsv:
    report: CsvReport

    def roster(self) -> Sourced[list[Employee]]:
        return _convert(
            self.report.load(EmployeeRow), lambda r: Employee(**r.model_dump())
        )


@dataclass
class HeadcountCsv:
    report: CsvReport

    def rollforward(self) -> Sourced[list[HeadcountRollforward]]:
        return _convert(
            self.report.load(HeadcountRow), lambda r: HeadcountRollforward(**r.model_dump())
        )


@dataclass
class PrivilegedRegisterCsv:
    report: CsvReport

    def grants(self) -> Sourced[list[PrivilegedGrant]]:
        return _convert(
            self.report.load(PrivilegedGrantRow), lambda r: PrivilegedGrant(**r.model_dump())
        )


@dataclass
class ChangeTicketCsv:
    report: CsvReport

    def tickets(self) -> Sourced[list[ChangeTicket]]:
        return _convert(self.report.load(ChangeTicketRow),
                        lambda r: ChangeTicket(**r.model_dump()))


@dataclass
class AccessRequestCsv:
    report: CsvReport

    def requests(self) -> Sourced[list[AccessRequest]]:
        def conv(r: AccessRequestRow) -> AccessRequest:
            d = r.model_dump()
            d["access_requested"] = tuple(
                x.strip() for x in r.access_requested.split(";") if x.strip())
            return AccessRequest(**d)
        return _convert(self.report.load(AccessRequestRow), conv)


@dataclass
class RootUsageLogCsv:
    report: CsvReport

    def uses(self) -> Sourced[list[RootUseRecord]]:
        return _convert(self.report.load(RootUseRow), lambda r: RootUseRecord(**r.model_dump()))


@dataclass
class IdentityMapCsv:
    report: CsvReport

    def links(self) -> Sourced[list[IdentityLink]]:
        return _convert(
            self.report.load(IdentityLinkRow), lambda r: IdentityLink(**r.model_dump())
        )


@dataclass
class AccessReviewCsv:
    header_report: CsvReport
    line_report: CsvReport

    def headers(self) -> Sourced[list[ReviewHeader]]:
        return _convert(
            self.header_report.load(ReviewHeaderRow), lambda r: ReviewHeader(**r.model_dump())
        )

    def lines(self) -> Sourced[list[ReviewLine]]:
        return _convert(
            self.line_report.load(ReviewLineRow), lambda r: ReviewLine(**r.model_dump())
        )


@dataclass
class DbAccountCsv:
    report: CsvReport

    def accounts(self) -> Sourced[list[DbAccount]]:
        def conv(r: DbAccountRow) -> DbAccount:
            d = r.model_dump()
            d["privileges"] = tuple(x.strip() for x in r.privileges.split(";") if x.strip())
            return DbAccount(**d)
        return _convert(self.report.load(DbAccountRow), conv)


@dataclass
class BackupJobReportCsv:
    report: CsvReport

    def jobs(self) -> Sourced[list[BackupJob]]:
        def conv(r: BackupJobRow) -> BackupJob:
            return BackupJob(
                job_id=r.backup_job_id, state=r.state, status_message=r.status_message or "",
                resource_arn=r.resource_arn, resource_type=r.resource_type,
                vault=r.backup_vault_name, plan_id=r.backup_plan_id, rule_id=r.backup_rule_id,
                created_at=r.creation_date, completed_at=r.completion_date,
                recovery_point_arn=r.recovery_point_arn)
        return _convert(self.report.load(BackupJobRow), conv)


@dataclass
class IncidentCsv:
    report: CsvReport

    def incidents(self) -> Sourced[list[Incident]]:
        return _convert(self.report.load(IncidentRow), lambda r: Incident(**r.model_dump()))


@dataclass
class RestoreTestLogCsv:
    report: CsvReport

    def tests(self) -> Sourced[list[RestoreTest]]:
        return _convert(self.report.load(RestoreTestRow),
                        lambda r: RestoreTest(**r.model_dump()))


@dataclass
class JobHistoryCsv:
    report: CsvReport

    def executions(self) -> Sourced[list[JobExecution]]:
        def conv(r: JobExecutionRow) -> JobExecution:
            return JobExecution(
                execution_arn=r.execution_arn, state_machine_arn=r.state_machine_arn,
                name=r.name, status=r.status, started_at=r.start_date, stopped_at=r.stop_date,
                error=r.error or "", cause=r.cause or "")
        return _convert(self.report.load(JobExecutionRow), conv)


@dataclass
class ReleaseRegisterCsv:
    report: CsvReport

    def releases(self) -> Sourced[list[ReleaseRecord]]:
        def conv(r: ReleaseRow) -> ReleaseRecord:
            d = r.model_dump()
            d["data_conversion"] = r.data_conversion == "Yes"
            return ReleaseRecord(**d)
        return _convert(self.report.load(ReleaseRow), conv)


@dataclass
class MigrationLogCsv:
    report: CsvReport
    _extracts: dict[str, Sourced[list[dict[str, str]]]] = field(default_factory=dict)

    def entities(self) -> Sourced[list[MigrationEntity]]:
        return _convert(self.report.load(MigrationRow),
                        lambda r: MigrationEntity(**r.model_dump()))

    def extract(self, relpath: str, system: str, parameters: dict[str, str]
                ) -> Sourced[list[dict[str, str]]] | None:
        """An extract named in the log, read as text rows and captured with its hash."""
        if relpath in self._extracts:
            hit = self._extracts[relpath]
            self.report.store.tag_active(hit.evidence)
            return hit
        path = (self.report.path.parent / relpath).resolve()
        base = self.report.path.parent.resolve()
        if base not in path.parents or not path.exists():
            return None
        started = datetime.now(UTC)
        raw = path.read_bytes()
        rows = list(csv.DictReader(io.StringIO(raw.decode("utf-8-sig"))))
        store = self.report.store
        ev = store.capture(
            relpath=f"{Path(self.report.evidence_relpath).parent.as_posix()}/{relpath}",
            raw=raw, source_system=system, adapter="csv_extract",
            call=f"Migration extract file {relpath}", parameters=parameters,
            started_at=started, completed_at=datetime.now(UTC), record_count=len(rows),
            source_as_of=None, caller_identity=None,
            notes="DEMO: synthetic extract." if store.mode == "demo" else "")
        store.tag_active(ev)
        sourced: Sourced[list[dict[str, str]]] = Sourced(rows, ev)
        self._extracts[relpath] = sourced
        return sourced
