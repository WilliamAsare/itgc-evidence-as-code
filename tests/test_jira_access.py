"""Jira Cloud as the access request source (AC-04).

The demo access requests are served by a fake Jira Cloud (see test_jira.FakeJira). The
adapter must return exactly the CSV's requests, and AC-04 must reach the same findings
from Jira as from the CSV.
"""

from __future__ import annotations

import dataclasses
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from itgc.adapters.capabilities import AccessRequest
from itgc.adapters.csv_reports import AccessRequestCsv, CsvReport
from itgc.adapters.jira import JiraAccessRequestSource, JiraDataError, _items
from itgc.adapters.sources import SourceBundle, _access_requests, build_sources
from itgc.config import JiraAccessRequests, RunConfig
from itgc.engine.runner import RunResult, run
from itgc.ipe.evidence_store import EvidenceStore
from tests.test_jira import SITE, FakeJira, jira_ts, user

SYSTEM, ACCOUNT, ATYPE, ACCESS, FOR = (f"customfield_2010{i}" for i in range(5))
REQ_TO_JIRA = {"Open": "Open", "Approved": "Approved", "Fulfilled": "Done", "Closed": "Closed",
               "Rejected": "Declined", "Cancelled": "Canceled"}


def access_cfg(**over: Any) -> JiraAccessRequests:
    data: dict[str, Any] = {
        "projects": ["AR"],
        "fields": {"system": SYSTEM, "account_name": ACCOUNT, "account_type": ATYPE,
                   "access_requested": ACCESS, "requested_for": FOR},
        "statuses": {v: k for k, v in REQ_TO_JIRA.items()},
        "systems": {"Amazon Web Services": "AWS", "GitHub": "GitHub"},
        "account_types": {"Employee": "human", "Service account": "service",
                          "Contractor": "external"},
    }
    data.update(over)
    return JiraAccessRequests.model_validate(data)


TYPE_TO_JIRA = {"human": "Employee", "service": "Service account", "external": "Contractor"}


class FakeAccessJira(FakeJira):
    project = "AR"

    def key_of(self, t: Any) -> str:
        return str(t.request_id)

    def created_of(self, t: Any) -> datetime:
        return t.requested_at  # type: ignore[no-any-return]

    def issue(self, r: AccessRequest) -> dict[str, Any]:  # type: ignore[override]
        fields = {
            "summary": f"Access for {r.account_name}",
            "status": {"name": REQ_TO_JIRA[r.status]},
            "created": jira_ts(r.requested_at),
            "reporter": self.u("service.desk@kestrelledger.example"),
            SYSTEM: {"value": "Amazon Web Services" if r.system == "AWS" else "GitHub"},
            ACCOUNT: r.account_name,
            ATYPE: {"value": TYPE_TO_JIRA[r.account_type]},
            ACCESS: [{"value": x} for x in r.access_requested],
            FOR: self.u(r.requested_for_email),
            **self.extra.get(r.request_id, {}),
        }
        return {"id": r.request_id.split("-")[1], "key": r.request_id, "fields": fields}

    def history(self, r: AccessRequest) -> list[dict[str, Any]]:  # type: ignore[override]
        if not (r.approved_by_email and r.approved_at):
            return []
        return [{"id": "1", "author": self.u(r.approved_by_email),
                 "created": jira_ts(r.approved_at),
                 "items": [{"field": "status", "toString": "Approved"}]}]


@pytest.fixture(scope="module")
def csv_requests(demo_cfg: RunConfig, tmp_path_factory: pytest.TempPathFactory
                 ) -> list[AccessRequest]:
    store = EvidenceStore(tmp_path_factory.mktemp("csv"), "demo")
    path = demo_cfg.resolve(demo_cfg.sources.access_requests)
    assert path
    return AccessRequestCsv(CsvReport(path, store, "client/access_requests.csv")
                            ).requests().value


def source(fake: FakeJira, cfg: RunConfig, store: EvidenceStore,
           jc: JiraAccessRequests | None = None) -> JiraAccessRequestSource:
    return JiraAccessRequestSource(fake.transport(), store, SITE, jc or access_cfg(), cfg.period)


def test_jira_returns_the_same_access_requests_as_the_csv_export(
        demo_cfg: RunConfig, csv_requests: list[AccessRequest], tmp_path: Path) -> None:
    store = EvidenceStore(tmp_path, "live")
    got = source(FakeAccessJira(csv_requests), demo_cfg, store).requests()
    assert got.value == sorted(csv_requests, key=lambda r: r.request_id)
    ev = got.evidence
    assert ev.raw_path.endswith("jira/access_requests.json") and ev.adapter == "jira"
    assert ev.record_count == len(csv_requests)
    assert 'project in ("AR")' in ev.parameters["jql"]
    assert json.loads((tmp_path / ev.raw_path).read_bytes())["changelogs"]


def test_ac04_reaches_the_same_findings_from_jira(
        demo_cfg: RunConfig, csv_requests: list[AccessRequest], tmp_path: Path) -> None:
    def findings(r: RunResult) -> object:
        return [(c.conclusion.value, sorted((x.check_id, x.result.value) for x in c.ipe_results),
                 sorted((d.attribute_id, d.occurrence_key, d.sub_item, d.condition)
                        for d in c.deviations)) for c in r.controls]

    fake = FakeAccessJira(csv_requests)

    def jira_sources(cfg: RunConfig, store: EvidenceStore) -> SourceBundle:
        return dataclasses.replace(build_sources(cfg, store, demo=True),
                                   access_requests=source(fake, cfg, store))

    from_csv = run(demo_cfg, demo=True, out_dir=tmp_path / "csv", control_ids=["AC-04"])
    from_jira = run(demo_cfg, demo=True, out_dir=tmp_path / "jira", control_ids=["AC-04"],
                    sources_factory=jira_sources)
    assert findings(from_jira) == findings(from_csv)
    assert from_jira.controls[0].deviations  # the demo exceptions still show


def test_unmapped_values_and_missing_fields_stop_the_run(
        demo_cfg: RunConfig, csv_requests: list[AccessRequest], tmp_path: Path) -> None:
    first = csv_requests[0].request_id
    fake = FakeAccessJira(csv_requests, extra_fields={first: {ACCOUNT: None, FOR: None}})
    jc = access_cfg(systems={"GitHub": "GitHub"}, account_types={"Employee": "human"})
    with pytest.raises(JiraDataError) as e:
        source(fake, demo_cfg, EvidenceStore(tmp_path, "live"), jc).requests()
    msg = str(e.value)
    assert "Jira access requests cannot be interpreted" in msg
    assert f"systems (field {SYSTEM}) not mapped under jira.access_requests.systems: " \
           "Amazon Web Services" in msg
    assert "account types" in msg and "Contractor" in msg
    assert f"requests with no account name (field {ACCOUNT}): {first}" in msg
    assert f"requests with no requested-for user (field {FOR}): {first}" in msg


def test_hidden_requested_for_email_is_reported(
        demo_cfg: RunConfig, csv_requests: list[AccessRequest], tmp_path: Path) -> None:
    who = csv_requests[0].requested_for_email
    with pytest.raises(JiraDataError, match=r"jira\.access_requests\.account_emails") as e:
        source(FakeAccessJira(csv_requests, hidden={who}), demo_cfg,
               EvidenceStore(tmp_path, "live")).requests()
    assert "requested for on" in str(e.value) and "no requested-for user" not in str(e.value)


def test_access_items_from_text_and_list_fields() -> None:
    assert _items("group:Engineering; policy:ReadOnlyAccess\nrole:member") == (
        "group:Engineering", "policy:ReadOnlyAccess", "role:member")
    assert _items([{"value": "role:member"}, "group:Ops", None]) == ("role:member", "group:Ops")
    assert _items(None) == ()


def test_access_request_config_rules(demo_cfg: RunConfig, tmp_path: Path,
                                     monkeypatch: pytest.MonkeyPatch) -> None:
    base = demo_cfg.model_dump(mode="json", exclude={"base_dir", "source_sha256"})
    jira = {"url": SITE, "access_requests": access_cfg().model_dump(mode="json")}
    with pytest.raises(ValidationError, match="access requests are configured twice"):
        RunConfig.model_validate({**base, "jira": jira})
    for bad, msg in [({"systems": {"Azure": "Azure"}}, "systems map to unknown"),
                     ({"account_types": {"Bot": "robot"}}, "account_types map to unknown"),
                     ({"statuses": {"Done": "Closed", "Shipped": "Implemented"}},
                      "statuses map to unknown")]:
        with pytest.raises(ValidationError, match=msg):
            access_cfg(**bad)
    with pytest.raises(ValidationError, match=r"jira\.url is required"):
        RunConfig.model_validate({**base, "jira": {"access_requests": jira["access_requests"]},
                                  "sources": {**base["sources"], "access_requests": None}})
    with pytest.raises(ValidationError, match="account_name"):
        JiraAccessRequests.model_validate({"projects": ["AR"], "fields": {"system": SYSTEM}})

    cfg = RunConfig.model_validate({**base, "jira": jira,
                                    "sources": {**base["sources"], "access_requests": None}})
    cfg = cfg.model_copy(update={"base_dir": tmp_path})
    monkeypatch.setenv("JIRA_EMAIL", "a@b.example")
    monkeypatch.setenv("JIRA_API_TOKEN", "secret")
    store = EvidenceStore(tmp_path / "run", "live")
    assert isinstance(_access_requests(cfg, store, None, demo=False), JiraAccessRequestSource)
    assert _access_requests(cfg, store, None, demo=True) is None
    # Jira access requests do not change which ticket keys CM-01 looks for.
    assert cfg.ticket_key_prefixes() == ["CHG"]
    assert user("x@y.example")["emailAddress"] == "x@y.example"


def test_every_entitlement_in_a_request_is_kept(
        demo_cfg: RunConfig, tmp_path: Path) -> None:
    at = datetime.fromisoformat("2026-03-02T09:00:00+00:00")
    r = AccessRequest("AR-9001", "AWS", "j.doe", "human", "jane.doe@x.example",
                      ("group:Engineering", "policy:ReadOnlyAccess"), at,
                      "boss@x.example", at, "Fulfilled")
    got = source(FakeAccessJira([r]), demo_cfg, EvidenceStore(tmp_path, "live")).requests()
    assert got.value == [r]
