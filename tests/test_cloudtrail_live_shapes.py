"""CloudTrail response shapes seen on a live AWS account, which the moto-backed and
synthetic tests did not reproduce."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from itgc.adapters.aws_cloudtrail import parse_events
from itgc.adapters.aws_iam import _dt
from itgc.adapters.capabilities import AuditEvent

ROLE = "AWS::IAM::Role"


def test_local_time_zone_times_are_converted_to_utc() -> None:
    """boto3 returns CloudTrail EventTime in the machine's local zone (here UTC-5)."""
    d = _dt(datetime.fromisoformat("2026-12-08T21:06:23-05:00"))
    assert d == datetime(2026, 12, 9, 2, 6, 23, tzinfo=UTC)
    assert d is not None and d.utcoffset() is not None and d.tzinfo is UTC
    assert _dt("2026-12-08T21:06:23-05:00") == d


def test_parsed_event_times_are_utc() -> None:
    raw = json.dumps([{"Events": [{
        "EventId": "1", "EventName": "CreateRole", "EventTime": "2026-12-08T21:06:23-05:00",
        "EventSource": "iam.amazonaws.com", "Username": "root", "ReadOnly": "false",
        "Resources": [], "CloudTrailEvent": "{}"}]}]).encode()
    (e,) = parse_events(raw, datetime(2026, 12, 1, tzinfo=UTC), datetime(2026, 12, 31, tzinfo=UTC))
    assert e.event_time.tzinfo is UTC and (e.event_time.day, e.event_time.hour) == (9, 2)


def _event(resources: tuple[tuple[str, str], ...], request: str = "") -> AuditEvent:
    return AuditEvent("1", datetime(2026, 12, 9, tzinfo=UTC), "CreateRole",
                      "iam.amazonaws.com", "root", False, resources, request_json=request)


def test_iam_names_prefers_request_and_drops_unique_ids_and_arns() -> None:
    e = _event(((ROLE, "AROASDA4RM4OZW54WBYDO"),
                (ROLE, "arn:aws:iam::111122223333:role/path/app"),
                (ROLE, "app")), '{"roleName": "app"}')
    assert e.iam_names(ROLE) == ["app"]


def test_iam_names_without_request_parameters() -> None:
    e = _event(((ROLE, "AROASDA4RM4OZW54WBYDO"), (ROLE, "arn:aws:iam::111122223333:role/app")))
    assert e.iam_names(ROLE) == ["app"]
    assert _event((("AWS::IAM::User", "AIDASDA4RM4OZW54WBYDO"), ("AWS::IAM::User", "bob")))\
        .iam_names("AWS::IAM::User") == ["bob"]
    assert e.iam_names("AWS::IAM::User") == []
