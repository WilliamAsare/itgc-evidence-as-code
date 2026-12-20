"""Scheduled jobs: EventBridge rules and Step Functions executions (read-only calls)."""

from __future__ import annotations

import json
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from itgc.adapters.aws_iam import AwsTransport, RawResponse, _dt
from itgc.adapters.capabilities import JobExecution, ScheduledRule, StateMachine
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import Sourced

API_EXECUTION_HISTORY_DAYS = 90
"""Step Functions keeps a standard workflow's execution history for 90 days after the
execution closes (Step Functions service quotas); the period has to come from the client."""


def _pages(raw: bytes) -> list[dict[str, Any]]:
    body = json.loads(raw)
    return body if isinstance(body, list) else [body]


def parse_execution(e: dict[str, Any]) -> JobExecution:
    started = _dt(e.get("startDate"))
    assert started is not None
    return JobExecution(
        execution_arn=e["executionArn"], state_machine_arn=e.get("stateMachineArn", ""),
        name=e.get("name", ""), status=e.get("status", ""), started_at=started,
        stopped_at=_dt(e.get("stopDate")))


@dataclass
class AwsJobs:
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
            relpath=relpath, raw=resp.raw, source_system=f"{system} ({self.region})",
            adapter="aws_jobs", call=resp.call, parameters=resp.parameters,
            started_at=resp.started_at, completed_at=resp.completed_at, record_count=count,
            source_as_of=resp.source_as_of, caller_identity=self.caller, notes=resp.notes)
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

    def scheduled_rules(self) -> Sourced[list[ScheduledRule]]:
        """Every rule on the default event bus (ListRules), with the targets of each
        scheduled rule (ListTargetsByRule)."""
        def fetch() -> RawResponse:
            listing = self.transport.read("events", "ListRules", {})
            names = [r["Name"] for page in _pages(listing.raw) for r in page.get("Rules", [])
                     if r.get("ScheduleExpression")]
            calls: list[tuple[str, Callable[[], RawResponse]]] = [
                ("ListRules", lambda: listing)]
            calls += [(f"ListTargetsByRule {n}", lambda n=n: self.transport.read(
                "events", "ListTargetsByRule", {"Rule": n})) for n in names]
            return self._bundle(calls, "events:ListRules and ListTargetsByRule")

        def parse(resp: RawResponse) -> tuple[list[ScheduledRule], int]:
            body = json.loads(resp.raw)
            out = []
            for page in body["ListRules"] if isinstance(body["ListRules"], list) \
                    else [body["ListRules"]]:
                for r in page.get("Rules", []):
                    targets = body.get(f"ListTargetsByRule {r['Name']}") or []
                    arns = tuple(t["Arn"] for p in (targets if isinstance(targets, list)
                                                    else [targets])
                                 for t in p.get("Targets", []))
                    out.append(ScheduledRule(
                        name=r["Name"], arn=r.get("Arn", ""),
                        schedule=r.get("ScheduleExpression") or None,
                        state=r.get("State", ""), targets=arns,
                        description=r.get("Description", "") or ""))
            return out, len(out)
        return self._sourced("rules", "aws/events/ScheduledRules.json", "Amazon EventBridge",
                             fetch, parse)

    def state_machines(self) -> Sourced[list[StateMachine]]:
        def parse(resp: RawResponse) -> tuple[list[StateMachine], int]:
            out = [StateMachine(m["stateMachineArn"], m.get("name", ""),
                                _dt(m.get("creationDate")))
                   for page in _pages(resp.raw) for m in page.get("stateMachines", [])]
            return out, len(out)
        return self._sourced(
            "machines", "aws/stepfunctions/ListStateMachines.json", "AWS Step Functions",
            lambda: self.transport.read("stepfunctions", "ListStateMachines", {}), parse)

    def recent_executions(self, state_machine_arns: list[str]) -> Sourced[list[JobExecution]]:
        """ListExecutions for each state machine: the executions Step Functions still holds
        (closed executions for 90 days)."""
        arns = sorted(set(state_machine_arns))

        def call(arn: str) -> Callable[[], RawResponse]:
            return lambda: self.transport.read("stepfunctions", "ListExecutions",
                                               {"stateMachineArn": arn})

        def fetch() -> RawResponse:
            return self._bundle([(f"ListExecutions {a}", call(a)) for a in arns],
                                "stepfunctions:ListExecutions")

        def parse(resp: RawResponse) -> tuple[list[JobExecution], int]:
            out = [parse_execution(e) for body in json.loads(resp.raw).values()
                   for page in (body if isinstance(body, list) else [body])
                   for e in page.get("executions", [])]
            return out, len(out)
        return self._sourced("executions " + ",".join(arns),
                             "aws/stepfunctions/ListExecutions.json", "AWS Step Functions",
                             fetch, parse)
