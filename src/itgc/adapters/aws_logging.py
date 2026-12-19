"""CloudTrail trail configuration and S3 log bucket settings (read-only calls)."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from itgc.adapters.aws_iam import AwsTransport, RawResponse, _dt
from itgc.adapters.capabilities import BucketConfig, EventSelection, Trail, TrailStatus
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import Sourced

S3_ERRORS = ("NoSuchBucketPolicy", "ObjectLockConfigurationNotFoundError",
             "NoSuchLifecycleConfiguration")


def _pages(raw: bytes) -> list[dict[str, Any]]:
    body = json.loads(raw)
    return body if isinstance(body, list) else [body]


def parse_selection(body: dict[str, Any]) -> EventSelection:
    """Management event coverage from basic or advanced event selectors."""
    kinds: set[str] = set()
    data = 0
    for sel in body.get("EventSelectors") or []:
        data += len(sel.get("DataResources") or [])
        if sel.get("IncludeManagementEvents", True):
            kinds.add(sel.get("ReadWriteType", "All"))
    for sel in body.get("AdvancedEventSelectors") or []:
        fields = {f["Field"]: f for f in sel.get("FieldSelectors", [])}
        if "Management" not in fields.get("eventCategory", {}).get("Equals", []):
            data += 1
            continue
        ro = fields.get("readOnly", {}).get("Equals", [])
        kinds.add("All" if not ro else ("ReadOnly" if ro == ["true"] else "WriteOnly"))
    if not kinds:
        return EventSelection(False, "", data)
    full = "All" in kinds or {"ReadOnly", "WriteOnly"} <= kinds
    return EventSelection(True, "All" if full else next(iter(kinds)), data)


def parse_bucket(bucket: str, parts: dict[str, Any]) -> BucketConfig:
    pol = parts.get("GetBucketPolicy", {})
    ver = parts.get("GetBucketVersioning", {})
    lock = parts.get("GetObjectLockConfiguration", {}).get("ObjectLockConfiguration") or {}
    rule = (lock.get("Rule") or {}).get("DefaultRetention") or {}
    life = parts.get("GetBucketLifecycleConfiguration", {})
    days = rule.get("Days") or (rule.get("Years", 0) * 365 or None)
    return BucketConfig(
        bucket=bucket,
        policy=json.loads(pol["Policy"]) if "Policy" in pol else None,
        versioning=ver.get("Status"),
        mfa_delete=ver.get("MFADelete") == "Enabled",
        object_lock={"mode": rule.get("Mode"), "days": days} if rule else None,
        object_lock_enabled=lock.get("ObjectLockEnabled") == "Enabled",
        lifecycle_rules=list(life.get("Rules") or []),
    )


@dataclass
class CloudTrailConfig:
    transport: AwsTransport
    store: EvidenceStore
    caller: str
    region: str
    _cache: dict[str, Sourced[Any]] = field(default_factory=dict)

    def _sourced(self, key: str, relpath: str, system: str, fetch: Callable[[], RawResponse],
                 parse: Callable[[RawResponse], tuple[Any, int]]) -> Sourced[Any]:
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        resp = fetch()
        value, count = parse(resp)
        ev = self.store.capture(
            relpath=relpath, raw=resp.raw, source_system=system, adapter="aws_logging",
            call=resp.call, parameters=resp.parameters, started_at=resp.started_at,
            completed_at=resp.completed_at, record_count=count, source_as_of=resp.source_as_of,
            caller_identity=self.caller, notes=resp.notes)
        self.store.tag_active(ev)
        sourced: Sourced[Any] = Sourced(value, ev)
        self._cache[key] = sourced
        return sourced

    def _bundle(self, items: list[str], call: Callable[[str], RawResponse],
                label: str) -> RawResponse:
        """Several calls captured as one evidence file, keyed by item."""
        bundle: dict[str, Any] = {}
        first: RawResponse | None = None
        for item in items:
            r = call(item)
            first = first or r
            bundle[item] = json.loads(r.raw)
        now = datetime.now(UTC)
        return RawResponse(
            raw=json_bytes(bundle), call=f"{label} for {len(items)} item(s); keyed by item",
            parameters={"items": items}, started_at=first.started_at if first else now,
            completed_at=now, source_as_of=first.source_as_of if first else None,
            notes=first.notes if first else "")

    @property
    def _ct(self) -> str:
        return f"AWS CloudTrail ({self.region})"

    def trails(self) -> Sourced[list[Trail]]:
        def parse(resp: RawResponse) -> tuple[list[Trail], int]:
            out = [Trail(
                name=t["Name"], arn=t["TrailARN"], home_region=t.get("HomeRegion", ""),
                multi_region=bool(t.get("IsMultiRegionTrail")),
                organization=bool(t.get("IsOrganizationTrail")),
                log_file_validation=bool(t.get("LogFileValidationEnabled")),
                bucket=t.get("S3BucketName", ""), prefix=t.get("S3KeyPrefix"),
                kms_key=t.get("KmsKeyId"),
                cloudwatch_log_group=t.get("CloudWatchLogsLogGroupArn"))
                for page in _pages(resp.raw) for t in page.get("trailList", [])]
            return out, len(out)
        return self._sourced("trails", "aws/cloudtrail/DescribeTrails.json", self._ct,
                             lambda: self.transport.read("cloudtrail", "DescribeTrails",
                                                         {"includeShadowTrails": True}), parse)

    def trail_names(self) -> Sourced[dict[str, str]]:
        """Every trail in the account, any region: ARN -> home region."""
        def parse(resp: RawResponse) -> tuple[dict[str, str], int]:
            out = {t["TrailARN"]: t.get("HomeRegion", "") for page in _pages(resp.raw)
                   for t in page.get("Trails", [])}
            return out, len(out)
        return self._sourced("list", "aws/cloudtrail/ListTrails.json", self._ct,
                             lambda: self.transport.read("cloudtrail", "ListTrails", {}), parse)

    def statuses(self, arns: list[str]) -> Sourced[dict[str, TrailStatus]]:
        def parse(resp: RawResponse) -> tuple[dict[str, TrailStatus], int]:
            out = {}
            for arn, b in json.loads(resp.raw).items():
                out[arn] = TrailStatus(
                    is_logging=bool(b.get("IsLogging")),
                    latest_delivery=_dt(b.get("LatestDeliveryTime")),
                    latest_delivery_error=b.get("LatestDeliveryError") or None,
                    start_logging=_dt(b.get("StartLoggingTime")),
                    stop_logging=_dt(b.get("StopLoggingTime")))
            return out, len(out)
        items = sorted(set(arns))
        return self._sourced(
            "status", "aws/cloudtrail/GetTrailStatus.json", self._ct,
            lambda: self._bundle(items, lambda a: self.transport.read(
                "cloudtrail", "GetTrailStatus", {"Name": a}), "cloudtrail:GetTrailStatus"),
            parse)

    def selectors(self, arns: list[str]) -> Sourced[dict[str, EventSelection]]:
        def parse(resp: RawResponse) -> tuple[dict[str, EventSelection], int]:
            out = {arn: parse_selection(b) for arn, b in json.loads(resp.raw).items()}
            return out, len(out)
        items = sorted(set(arns))
        return self._sourced(
            "selectors", "aws/cloudtrail/GetEventSelectors.json", self._ct,
            lambda: self._bundle(items, lambda a: self.transport.read(
                "cloudtrail", "GetEventSelectors", {"TrailName": a}),
                "cloudtrail:GetEventSelectors"), parse)

    def bucket(self, name: str) -> Sourced[BucketConfig]:
        ops = ["GetBucketPolicy", "GetBucketVersioning", "GetObjectLockConfiguration",
               "GetBucketLifecycleConfiguration"]

        def parse(resp: RawResponse) -> tuple[BucketConfig, int]:
            return parse_bucket(name, json.loads(resp.raw)), 1
        return self._sourced(
            f"bucket:{name}", f"aws/s3/{name}.json", f"AWS S3 bucket {name}",
            lambda: self._bundle(ops, lambda op: self.transport.read(
                "s3", op, {"Bucket": name}, S3_ERRORS), f"s3 configuration of {name}"),
            parse)
