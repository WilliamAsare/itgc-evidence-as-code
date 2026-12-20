"""AWS Backup plans, selections and recent jobs (read-only calls)."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from itgc.adapters.aws_iam import AwsTransport, RawResponse, _dt
from itgc.adapters.capabilities import (
    BackupJob,
    BackupRule,
    BackupSelection,
    RestoreJob,
    RestoreJobs,
)
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import Sourced

API_JOB_HISTORY_DAYS = 30
"""ListBackupJobs returns backup jobs for the last 30 days only (AWS Backup API reference)."""


def _pages(raw: bytes) -> list[dict[str, Any]]:
    body = json.loads(raw)
    return body if isinstance(body, list) else [body]


def parse_job(j: dict[str, Any]) -> BackupJob:
    by = j.get("CreatedBy") or {}
    created = _dt(j.get("CreationDate"))
    assert created is not None
    return BackupJob(
        job_id=j["BackupJobId"], state=j.get("State", ""),
        status_message=j.get("StatusMessage", "") or "", resource_arn=j.get("ResourceArn", ""),
        resource_type=j.get("ResourceType", ""), vault=j.get("BackupVaultName", ""),
        plan_id=by.get("BackupPlanId") or None, rule_id=by.get("BackupRuleId") or None,
        created_at=created, completed_at=_dt(j.get("CompletionDate")))


def parse_restore_job(j: dict[str, Any]) -> RestoreJob:
    created = _dt(j.get("CreationDate"))
    assert created is not None
    return RestoreJob(
        job_id=j["RestoreJobId"], status=j.get("Status", ""),
        status_message=j.get("StatusMessage", "") or "",
        recovery_point_arn=j.get("RecoveryPointArn", ""),
        created_resource_arn=j.get("CreatedResourceArn"), resource_type=j.get("ResourceType", ""),
        created_at=created, completed_at=_dt(j.get("CompletionDate")),
        testing_plan_arn=(j.get("CreatedBy") or {}).get("RestoreTestingPlanArn"),
        validation_status=j.get("ValidationStatus"))


def parse_selection(body: dict[str, Any]) -> BackupSelection:
    sel = body.get("BackupSelection") or {}
    resources = tuple(sel.get("Resources") or [])
    conditions = sel.get("Conditions") or {}
    conditional = bool(sel.get("ListOfTags") or sel.get("NotResources")
                       or any(conditions.get(k) for k in conditions)
                       or any("*" in r for r in resources))
    return BackupSelection(
        plan_id=body.get("BackupPlanId", ""), selection_id=body.get("SelectionId", ""),
        name=sel.get("SelectionName", ""), created_at=_dt(body.get("CreationDate")),
        resources=tuple(r for r in resources if "*" not in r), conditional=conditional)


@dataclass
class AwsBackup:
    transport: AwsTransport
    store: EvidenceStore
    caller: str
    region: str
    _cache: dict[str, Sourced[Any]] = field(default_factory=dict)

    @property
    def _system(self) -> str:
        return f"AWS Backup ({self.region})"

    def _sourced(self, key: str, relpath: str, fetch: Callable[[], RawResponse],
                 parse: Callable[[RawResponse], tuple[Any, int]]) -> Sourced[Any]:
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        resp = fetch()
        value, count = parse(resp)
        ev = self.store.capture(
            relpath=relpath, raw=resp.raw, source_system=self._system, adapter="aws_backup",
            call=resp.call, parameters=resp.parameters, started_at=resp.started_at,
            completed_at=resp.completed_at, record_count=count, source_as_of=resp.source_as_of,
            caller_identity=self.caller, notes=resp.notes)
        self.store.tag_active(ev)
        sourced: Sourced[Any] = Sourced(value, ev)
        self._cache[key] = sourced
        return sourced

    def _bundle(self, calls: list[tuple[str, Callable[[], RawResponse]]],
                label: str) -> RawResponse:
        bundle: dict[str, Any] = {}
        first: RawResponse | None = None
        for key, call in calls:
            r = call()
            first = first or r
            bundle[key] = json.loads(r.raw)
        now = datetime.now(UTC)
        return RawResponse(
            raw=json_bytes(bundle), call=f"{label}: {len(calls)} call(s), keyed by request",
            parameters={}, started_at=first.started_at if first else now, completed_at=now,
            source_as_of=first.source_as_of if first else None,
            notes=first.notes if first else "")

    def recent_jobs(self) -> Sourced[list[BackupJob]]:
        def parse(resp: RawResponse) -> tuple[list[BackupJob], int]:
            jobs = [parse_job(j) for page in _pages(resp.raw) for j in page.get("BackupJobs", [])]
            return jobs, len(jobs)
        return self._sourced("jobs", "aws/backup/ListBackupJobs.json",
                             lambda: self.transport.read("backup", "ListBackupJobs", {}), parse)

    def rules(self) -> Sourced[list[BackupRule]]:
        """Every backup plan (ListBackupPlans) with its current rules (GetBackupPlan)."""
        def fetch() -> RawResponse:
            listing = self.transport.read("backup", "ListBackupPlans", {})
            ids = [p["BackupPlanId"] for page in _pages(listing.raw)
                   for p in page.get("BackupPlansList", [])]
            calls: list[tuple[str, Callable[[], RawResponse]]] = [
                ("ListBackupPlans", lambda: listing)]
            calls += [(f"GetBackupPlan {i}", lambda i=i: self.transport.read(
                "backup", "GetBackupPlan", {"BackupPlanId": i})) for i in ids]
            return self._bundle(calls, "backup:ListBackupPlans and GetBackupPlan")

        def parse(resp: RawResponse) -> tuple[list[BackupRule], int]:
            out = []
            for key, body in json.loads(resp.raw).items():
                if not key.startswith("GetBackupPlan "):
                    continue
                plan = body.get("BackupPlan") or {}
                for r in plan.get("Rules", []):
                    out.append(BackupRule(
                        plan_id=body["BackupPlanId"], plan_name=plan.get("BackupPlanName", ""),
                        plan_created_at=_dt(body.get("CreationDate")), rule_id=r["RuleId"],
                        rule_name=r.get("RuleName", ""), schedule=r.get("ScheduleExpression"),
                        timezone=r.get("ScheduleExpressionTimezone") or "Etc/UTC",
                        start_window_minutes=int(r.get("StartWindowMinutes") or 480),
                        vault=r.get("TargetBackupVaultName", "")))
            return out, len(out)
        return self._sourced("rules", "aws/backup/BackupPlans.json", fetch, parse)

    def selections(self, plan_ids: list[str]) -> Sourced[list[BackupSelection]]:
        """Resource assignments of each plan (ListBackupSelections, GetBackupSelection)."""
        def fetch() -> RawResponse:
            calls: list[tuple[str, Callable[[], RawResponse]]] = []
            for pid in sorted(set(plan_ids)):
                listing = self.transport.read("backup", "ListBackupSelections",
                                              {"BackupPlanId": pid})
                calls.append((f"ListBackupSelections {pid}", lambda r=listing: r))  # type: ignore[misc]
                for page in _pages(listing.raw):
                    for s in page.get("BackupSelectionsList", []):
                        sid = s["SelectionId"]
                        calls.append((f"GetBackupSelection {pid} {sid}",
                                      lambda p=pid, s=sid: self.transport.read(  # type: ignore[misc]
                                          "backup", "GetBackupSelection",
                                          {"BackupPlanId": p, "SelectionId": s})))
            return self._bundle(calls, "backup:ListBackupSelections and GetBackupSelection")

        def parse(resp: RawResponse) -> tuple[list[BackupSelection], int]:
            out = [parse_selection(b) for k, b in json.loads(resp.raw).items()
                   if k.startswith("GetBackupSelection ")]
            return out, len(out)
        return self._sourced("selections", "aws/backup/BackupSelections.json", fetch, parse)

    def restore_jobs(self, also: list[str]) -> Sourced[RestoreJobs]:
        """ListRestoreJobs, plus DescribeRestoreJob for each ID in `also` that the listing
        does not return (history the listing no longer covers). A job AWS cannot find is
        kept as evidence (ResourceNotFoundException)."""
        def fetch() -> RawResponse:
            listing = self.transport.read("backup", "ListRestoreJobs", {})
            listed = {j["RestoreJobId"] for page in _pages(listing.raw)
                      for j in page.get("RestoreJobs", [])}
            calls: list[tuple[str, Callable[[], RawResponse]]] = [
                ("ListRestoreJobs", lambda: listing)]
            calls += [(f"DescribeRestoreJob {i}",
                       lambda i=i: self.transport.read(
                           "backup", "DescribeRestoreJob", {"RestoreJobId": i},
                           ("ResourceNotFoundException",)))
                      for i in sorted(set(also) - listed)]
            return self._bundle(calls, "backup:ListRestoreJobs and DescribeRestoreJob")

        def parse(resp: RawResponse) -> tuple[RestoreJobs, int]:
            body = json.loads(resp.raw)
            listed = [parse_restore_job(j) for page in _pages(json.dumps(
                body["ListRestoreJobs"]).encode()) for j in page.get("RestoreJobs", [])]
            described: dict[str, RestoreJob | None] = {}
            for key, b in body.items():
                if key.startswith("DescribeRestoreJob "):
                    described[key.split(" ", 1)[1]] = None if "Error" in b else \
                        parse_restore_job(b)
            return RestoreJobs(listed, described), len(listed) + len(described)
        return self._sourced(f"restore:{','.join(sorted(set(also)))}",
                             "aws/backup/RestoreJobs.json", fetch, parse)
