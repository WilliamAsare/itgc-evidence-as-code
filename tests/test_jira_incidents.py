"""Jira Cloud as the incident source (OP-01, OP-02, OP-03, OP-05).

The demo incidents are served by a fake Jira Cloud (see test_jira.FakeJira). The adapter
must return exactly the CSV's incidents, and the four controls that read incidents must
reach the same findings from Jira as from the CSV.
"""

from __future__ import annotations

import dataclasses
import json
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from itgc.adapters.capabilities import Incident
from itgc.adapters.csv_reports import CsvReport, IncidentCsv
from itgc.adapters.jira import JiraDataError, JiraIncidentSource
from itgc.adapters.sources import SourceBundle, _incidents, build_sources
from itgc.config import JiraIncidents, RunConfig
from itgc.engine.runner import RunResult, run
from itgc.ipe.evidence_store import EvidenceStore
from tests.test_jira import SITE, FakeJira, jira_ts

CATEGORY, SYSTEM, REF, CAUSE = (f"customfield_3010{i}" for i in range(4))
INC_TO_JIRA = {"Open": "Open", "In Progress": "In Progress", "Resolved": "Resolved",
               "Closed": "Done", "Cancelled": "Canceled"}
PRIORITY_TO_JIRA = {"P1": "Highest", "P2": "High", "P3": "Medium", "P4": "Low"}
CONTROLS = ["OP-01", "OP-02", "OP-03", "OP-05"]


def incident_cfg(**over: Any) -> JiraIncidents:
    data: dict[str, Any] = {
        "projects": ["INC"],
        "fields": {"category": CATEGORY, "system": SYSTEM, "related_ref": REF,
                   "root_cause": CAUSE},
        "statuses": {v: k for k, v in INC_TO_JIRA.items()},
    }
    data.update(over)
    return JiraIncidents.model_validate(data)


class FakeIncidentJira(FakeJira):
    project = "INC"

    def key_of(self, t: Any) -> str:
        return str(t.incident_id)

    def created_of(self, t: Any) -> datetime:
        return t.opened_at  # type: ignore[no-any-return]

    def issue(self, i: Incident) -> dict[str, Any]:  # type: ignore[override]
        cause = ({"type": "doc", "content": [{"type": "paragraph", "content": [
            {"type": "text", "text": i.root_cause}]}]} if i.root_cause else None)
        fields = {
            "summary": i.title,
            "status": {"name": INC_TO_JIRA[i.status]},
            "created": jira_ts(i.opened_at),
            "resolutiondate": jira_ts(i.resolved_at) if i.resolved_at else None,
            "priority": {"name": PRIORITY_TO_JIRA[i.priority]} if i.priority else None,
            "reporter": self.u(i.reported_by_email) if i.reported_by_email else None,
            "assignee": self.u(i.assigned_to_email) if i.assigned_to_email else None,
            CATEGORY: {"value": i.category},
            SYSTEM: i.system,
            REF: i.related_ref,
            CAUSE: cause,
            **self.extra.get(i.incident_id, {}),
        }
        return {"id": i.incident_id.split("-")[1], "key": i.incident_id, "fields": fields}


@pytest.fixture(scope="module")
def csv_incidents(demo_cfg: RunConfig, tmp_path_factory: pytest.TempPathFactory
                  ) -> list[Incident]:
    store = EvidenceStore(tmp_path_factory.mktemp("csv"), "demo")
    path = demo_cfg.resolve(demo_cfg.sources.incidents)
    assert path
    return IncidentCsv(CsvReport(path, store, "client/incidents.csv")).incidents().value


def source(fake: FakeJira, cfg: RunConfig, store: EvidenceStore,
           jc: JiraIncidents | None = None) -> JiraIncidentSource:
    return JiraIncidentSource(fake.transport(), store, SITE, jc or incident_cfg(), cfg.period)


def test_jira_returns_the_same_incidents_as_the_csv_export(
        demo_cfg: RunConfig, csv_incidents: list[Incident], tmp_path: Path) -> None:
    fake = FakeIncidentJira(csv_incidents)
    got = source(fake, demo_cfg, EvidenceStore(tmp_path, "live")).incidents()
    # The CSV export runs to December; Jira is searched to 30 days after the period.
    window_end = datetime.fromisoformat("2026-10-31T00:00:00+00:00")
    inside = [i for i in csv_incidents if i.opened_at < window_end]
    assert 0 < len(csv_incidents) - len(inside) == 8
    assert got.value == sorted(inside, key=lambda i: i.incident_id)
    ev = got.evidence
    assert ev.raw_path.endswith("jira/incidents.json") and ev.record_count == len(inside)
    # The incident export integrity check reads opened_from / opened_to.
    assert (ev.parameters["opened_from"], ev.parameters["opened_to"]) == ("2025-07-03",
                                                                          "2026-10-30")
    assert "approval_method" not in ev.parameters
    # Incidents carry no approval, so no issue histories are read.
    assert not any("changelog" in r.url.path for r in fake.requests)
    assert json.loads((tmp_path / ev.raw_path).read_bytes())["changelogs"] == {}


def test_incident_controls_reach_the_same_findings_from_jira(
        demo_cfg: RunConfig, csv_incidents: list[Incident], tmp_path: Path) -> None:
    def findings(r: RunResult) -> dict[str, object]:
        return {c.control_id: (c.conclusion.value,
                               sorted((x.check_id, x.result.value) for x in c.ipe_results),
                               sorted((d.attribute_id, d.occurrence_key, d.sub_item, d.condition)
                                      for d in c.deviations))
                for c in r.controls}

    fake = FakeIncidentJira(csv_incidents)

    def jira_sources(cfg: RunConfig, store: EvidenceStore) -> SourceBundle:
        return dataclasses.replace(build_sources(cfg, store, demo=True),
                                   incidents=source(fake, cfg, store))

    from_csv = run(demo_cfg, demo=True, out_dir=tmp_path / "csv", control_ids=CONTROLS)
    from_jira = run(demo_cfg, demo=True, out_dir=tmp_path / "jira", control_ids=CONTROLS,
                    sources_factory=jira_sources)
    assert findings(from_jira) == findings(from_csv)
    assert {c.control_id for c in from_jira.controls if c.deviations}  # exceptions still show


def test_unmapped_values_and_missing_category_stop_the_run(
        demo_cfg: RunConfig, csv_incidents: list[Incident], tmp_path: Path) -> None:
    first = csv_incidents[0].incident_id
    fake = FakeIncidentJira(csv_incidents, extra_fields={first: {CATEGORY: None}})
    jc = incident_cfg(priorities={"Highest": "P1", "High": "P2", "Medium": "P3"},
                      statuses={"Done": "Closed"})
    with pytest.raises(JiraDataError) as e:
        source(fake, demo_cfg, EvidenceStore(tmp_path, "live"), jc).incidents()
    msg = str(e.value)
    assert "Jira incidents cannot be interpreted" in msg
    assert "priorities (field priority) not mapped under jira.incidents.priorities: Low" in msg
    assert "statuses not mapped under jira.incidents.statuses: " in msg and "Canceled" in msg
    assert f"incidents with no category (field {CATEGORY}): {first}" in msg


def test_blank_priority_and_people_are_kept_as_unassigned(
        demo_cfg: RunConfig, tmp_path: Path) -> None:
    at = datetime.fromisoformat("2026-02-01T10:00:00+00:00")
    i = Incident("INC-9", "Slow", "Application", None, None, None, at, None, "Open", None,
                 None, None)
    got = source(FakeIncidentJira([i]), demo_cfg, EvidenceStore(tmp_path, "live")).incidents()
    assert got.value == [i]


def test_hidden_assignee_email_is_reported(
        demo_cfg: RunConfig, csv_incidents: list[Incident], tmp_path: Path) -> None:
    who = next(i.assigned_to_email for i in csv_incidents if i.assigned_to_email)
    assert who
    with pytest.raises(JiraDataError, match=r"jira\.incidents\.account_emails") as e:
        source(FakeIncidentJira(csv_incidents, hidden={who}), demo_cfg,
               EvidenceStore(tmp_path, "live")).incidents()
    assert "assignee on" in str(e.value)


def test_incident_config_rules(demo_cfg: RunConfig, tmp_path: Path,
                               monkeypatch: pytest.MonkeyPatch) -> None:
    base = demo_cfg.model_dump(mode="json", exclude={"base_dir", "source_sha256"})
    jira = {"url": SITE, "incidents": incident_cfg().model_dump(mode="json")}
    with pytest.raises(ValidationError, match="incidents are configured twice"):
        RunConfig.model_validate({**base, "jira": jira})
    with pytest.raises(ValidationError, match="priorities map to unknown"):
        incident_cfg(priorities={"Blocker": "P0"})
    with pytest.raises(ValidationError, match="statuses map to unknown"):
        incident_cfg(statuses={"Done": "Fulfilled"})
    with pytest.raises(ValidationError, match="approval"):
        JiraIncidents.model_validate({"projects": ["INC"], "approval": {"method": "fields"}})
    assert incident_cfg().fields.resolved_at == "resolutiondate"

    cfg = RunConfig.model_validate({**base, "jira": jira,
                                    "sources": {**base["sources"], "incidents": None}})
    cfg = cfg.model_copy(update={"base_dir": tmp_path})
    monkeypatch.setenv("JIRA_EMAIL", "a@b.example")
    monkeypatch.setenv("JIRA_API_TOKEN", "secret")
    store = EvidenceStore(tmp_path / "run", "live")
    assert isinstance(_incidents(cfg, store, None, demo=False), JiraIncidentSource)
    assert _incidents(cfg, store, None, demo=True) is None
