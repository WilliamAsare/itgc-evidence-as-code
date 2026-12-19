"""AWS RDS inventory adapter (read-only Describe calls through the guarded AWS transport)."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from itgc.adapters.aws_iam import AwsTransport, RawResponse
from itgc.adapters.capabilities import DbInstance
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import Sourced


@dataclass
class RdsInventory:
    transport: AwsTransport
    store: EvidenceStore
    caller: str
    region: str
    _cache: dict[str, Sourced[Any]] = field(default_factory=dict)

    @property
    def source_system(self) -> str:
        return f"AWS RDS ({self.region})"

    def _capture(self, key: str, relpath: str, resp: RawResponse, count: int,
                 value: Any) -> Sourced[Any]:
        ev = self.store.capture(
            relpath=relpath, raw=resp.raw, source_system=self.source_system, adapter="aws_rds",
            call=resp.call, parameters=resp.parameters, started_at=resp.started_at,
            completed_at=resp.completed_at, record_count=count, source_as_of=resp.source_as_of,
            caller_identity=self.caller, notes=resp.notes)
        self.store.tag_active(ev)
        sourced: Sourced[Any] = Sourced(value, ev)
        self._cache[key] = sourced
        return sourced

    def _hit(self, key: str) -> Sourced[Any] | None:
        hit = self._cache.get(key)
        if hit:
            self.store.tag_active(hit.evidence)
        return hit

    def instances(self) -> Sourced[list[DbInstance]]:
        if hit := self._hit("instances"):
            return hit
        resp = self.transport.rds_paginate("DescribeDBInstances", {})
        out = []
        for page in json.loads(resp.raw):
            for d in page.get("DBInstances", []):
                groups = d.get("DBParameterGroups") or []
                out.append(DbInstance(
                    identifier=d["DBInstanceIdentifier"], arn=d["DBInstanceArn"],
                    resource_id=d.get("DbiResourceId", ""),
                    cluster=d.get("DBClusterIdentifier"), engine=d["Engine"],
                    master_username=d.get("MasterUsername", ""),
                    iam_auth=bool(d.get("IAMDatabaseAuthenticationEnabled")),
                    log_exports=tuple(d.get("EnabledCloudwatchLogsExports") or ()),
                    parameter_group=groups[0]["DBParameterGroupName"] if groups else None,
                    activity_stream=d.get("ActivityStreamStatus"),
                    tags={t["Key"]: t["Value"] for t in d.get("TagList") or []}))
        return self._capture("instances", "aws/rds/DescribeDBInstances.json", resp, len(out),
                             out)

    def parameters(self, groups: list[str]) -> Sourced[dict[str, dict[str, str]]]:
        """Parameters with a value, per parameter group; one evidence file keyed by group."""
        names = sorted(set(groups))
        key = "params:" + ",".join(names)
        if hit := self._hit(key):
            return hit
        bundle: dict[str, Any] = {}
        value: dict[str, dict[str, str]] = {}
        first: RawResponse | None = None
        for g in names:
            resp = self.transport.rds_paginate("DescribeDBParameters",
                                               {"DBParameterGroupName": g})
            first = first or resp
            pages = json.loads(resp.raw)
            bundle[g] = pages
            value[g] = {p["ParameterName"]: str(p["ParameterValue"])
                        for page in pages for p in page.get("Parameters", [])
                        if "ParameterValue" in p}
        resp = RawResponse(
            raw=json_bytes(bundle),
            call=(f"rds:DescribeDBParameters for {len(names)} parameter group(s); responses "
                  "keyed by DBParameterGroupName"),
            parameters={"DBParameterGroupName": names},
            started_at=first.started_at if first else datetime.now(UTC),
            completed_at=first.completed_at if first else datetime.now(UTC),
            source_as_of=first.source_as_of if first else None,
            notes=first.notes if first else "")
        return self._capture(key, "aws/rds/DescribeDBParameters.json", resp,
                             sum(len(v) for v in value.values()), value)
