"""AWS CloudTrail adapter (implements AuditLogSource).

Uses cloudtrail:LookupEvents through the same guarded transport as IAM. The
event-history window the source can answer for is recorded on every result, so
controls can raise an IPE exception when a query reaches back further than the
log retains (LookupEvents keeps 90 days).
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from itgc.adapters.aws_iam import AwsTransport, RawResponse, _dt
from itgc.adapters.capabilities import AuditEvent, AuditLog
from itgc.ipe.evidence_store import EvidenceStore
from itgc.ipe.models import Sourced


def _request_json(detail: str | None) -> str:
    """requestParameters from the CloudTrailEvent document, as canonical JSON."""
    try:
        params = json.loads(detail).get("requestParameters") if detail else None
    except (ValueError, AttributeError):
        return ""
    return json.dumps(params, sort_keys=True) if params else ""


def parse_events(raw: bytes, start: datetime, end: datetime) -> list[AuditEvent]:
    pages: list[dict[str, Any]] = json.loads(raw)
    out = []
    for page in pages:
        for e in page.get("Events", []):
            when = _dt(e["EventTime"])
            assert when is not None
            if not (start <= when <= end):
                continue
            out.append(AuditEvent(
                event_id=e["EventId"],
                event_time=when,
                event_name=e["EventName"],
                event_source=e.get("EventSource", ""),
                actor=e.get("Username", ""),
                read_only=str(e.get("ReadOnly", "")).lower() == "true",
                resources=tuple((r.get("ResourceType", ""), r.get("ResourceName", ""))
                                for r in e.get("Resources", []) or []),
                access_key_id=e.get("AccessKeyId"),
                request_json=_request_json(e.get("CloudTrailEvent")),
            ))
    out.sort(key=lambda ev: ev.event_time)
    return out


def _safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9._@-]", "_", value)


@dataclass
class CloudTrailAuditLog:
    transport: AwsTransport
    store: EvidenceStore
    caller: str
    _cache: dict[tuple[str, str, str, str], Sourced[AuditLog]] = field(default_factory=dict)

    def _query(self, key: str, value: str, start: datetime, end: datetime) -> Sourced[AuditLog]:
        ck = (key, value, start.isoformat(), end.isoformat())
        if ck in self._cache:
            hit = self._cache[ck]
            self.store.tag_active(hit.evidence)
            return hit
        resp: RawResponse = self.transport.lookup_events(key, value, start, end)
        events = parse_events(resp.raw, start, end)
        log = AuditLog(
            query=f"{key}={value}",
            events=events,
            query_start=start,
            query_end=end,
            coverage_start=self.transport.event_history_start(),
        )
        ev = self.store.capture(
            relpath=f"aws/cloudtrail/LookupEvents_{_safe(key)}_{_safe(value)}.json",
            raw=resp.raw,
            source_system="AWS CloudTrail (management events)",
            adapter="aws_cloudtrail",
            call=resp.call,
            parameters=resp.parameters,
            started_at=resp.started_at,
            completed_at=resp.completed_at,
            record_count=len(events),
            source_as_of=resp.source_as_of,
            caller_identity=self.caller,
            notes=" ".join(x for x in (
                resp.notes, f"Event history available from {log.coverage_start.isoformat()}."
            ) if x),
        )
        self.store.tag_active(ev)
        sourced = Sourced(log, ev)
        self._cache[ck] = sourced
        return sourced

    def identity_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]:
        return self._query("EventSource", "iam.amazonaws.com", start, end)

    def trail_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]:
        return self._query("EventSource", "cloudtrail.amazonaws.com", start, end)

    def backup_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]:
        return self._query("EventSource", "backup.amazonaws.com", start, end)

    def scheduler_changes(self, start: datetime, end: datetime) -> Sourced[AuditLog]:
        return self._query("EventSource", "events.amazonaws.com", start, end)

    def activity_by(self, principal: str, start: datetime, end: datetime) -> Sourced[AuditLog]:
        return self._query("Username", principal, start, end)
