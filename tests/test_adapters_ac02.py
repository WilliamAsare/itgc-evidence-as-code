"""CloudTrail and GitHub adapters."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import httpx
import pytest
import respx

from itgc.adapters.aws_cloudtrail import CloudTrailAuditLog, parse_events
from itgc.adapters.aws_iam import FixtureAwsTransport
from itgc.adapters.github import (
    GitHubOrg,
    LiveGitHubTransport,
    ReadOnlyClient,
    ReadOnlyViolation,
)
from itgc.config import demo_data_dir
from itgc.ipe.evidence_store import EvidenceStore, json_bytes

T0 = datetime(2026, 8, 14, tzinfo=UTC)


def _page(*events: dict[str, object]) -> bytes:
    return json_bytes([{"Events": list(events)}])


def _ev(eid: str, when: datetime, name: str = "ListBuckets") -> dict[str, object]:
    return {"EventId": eid, "EventName": name, "EventTime": when, "EventSource":
            "s3.amazonaws.com", "Username": "b.holt", "ReadOnly": "true", "Resources": [],
            "AccessKeyId": "AKIA1"}


def test_parse_events_filters_window_and_sorts() -> None:
    raw = _page(_ev("3", T0 + timedelta(days=5)), _ev("1", T0 - timedelta(hours=1)),
                _ev("2", T0 + timedelta(days=2)))
    evs = parse_events(raw, T0, T0 + timedelta(days=3))
    assert [e.event_id for e in evs] == ["2"]
    assert evs[0].read_only and evs[0].access_key_id == "AKIA1"


def test_cloudtrail_fixture_records_coverage(tmp_path: Path) -> None:
    transport = FixtureAwsTransport(demo_data_dir() / "aws")
    store = EvidenceStore(tmp_path, "demo")
    ct = CloudTrailAuditLog(transport, store, "caller")
    s = ct.activity_by("b.holt", T0, datetime(2026, 12, 19, tzinfo=UTC))
    assert [(e.event_name, e.event_time) for e in s.value.events] == [
        ("DescribeServices", datetime(2026, 8, 14, 15, 2, tzinfo=UTC))]
    root = ct.activity_by("root", datetime(2025, 10, 1, tzinfo=UTC),
                          datetime(2026, 12, 19, tzinfo=UTC))
    assert len(root.value.events) == 5  # several events in one response
    assert s.value.coverage_start == datetime(2025, 9, 1, tzinfo=UTC)
    assert s.value.covers_query
    assert s.evidence.raw_path == "evidence/aws/cloudtrail/LookupEvents_Username_b.holt.json"
    # Unknown user: empty response, still captured as evidence.
    empty = ct.activity_by("nobody", T0, datetime(2026, 12, 19, tzinfo=UTC))
    assert empty.value.events == [] and empty.evidence.record_count == 0


def test_github_client_refuses_non_get() -> None:
    client = ReadOnlyClient("t")
    for method in ("POST", "PUT", "PATCH", "DELETE"):
        with pytest.raises(ReadOnlyViolation):
            client.request(method, "/orgs/x/members/y")


def test_github_token_required(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="GITHUB_TOKEN"):
        LiveGitHubTransport()


@respx.mock
def test_github_members_paginated_and_captured(monkeypatch: pytest.MonkeyPatch,
                                               tmp_path: Path) -> None:
    monkeypatch.setenv("GITHUB_TOKEN", "test-token")
    base = "https://api.github.com"
    respx.get(f"{base}/user").mock(return_value=httpx.Response(200, json={"login": "auditor"}))
    page2 = f"{base}/organizations/1/members?role=all&per_page=100&page=2"
    respx.get(f"{base}/orgs/acme/members", params={"role": "all", "per_page": "100"}).mock(
        return_value=httpx.Response(
            200, json=[{"login": "a", "id": 1, "type": "User"}],
            headers={"Link": f'<{page2}>; rel="next"'}))
    route2 = respx.get(page2).mock(
        return_value=httpx.Response(200, json=[{"login": "b", "id": 2, "type": "User"}]))
    org = GitHubOrg(LiveGitHubTransport(), EvidenceStore(tmp_path, "live"), "acme")
    s = org.org_members()
    assert [m.login for m in s.value] == ["a", "b"]
    assert route2.called
    assert s.evidence.record_count == 2
    assert s.evidence.caller_identity == "auditor"
    assert "2 page(s)" in s.evidence.call
    sent = respx.calls[1].request
    assert sent.headers["Authorization"] == "Bearer test-token"
    assert all(c.request.method == "GET" for c in respx.calls)
