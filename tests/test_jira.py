"""Jira Cloud change ticket adapter.

A fake Jira Cloud serves the demo change tickets through the real HTTP client
(httpx.MockTransport), with small pages so pagination is exercised. The adapter must
return exactly the tickets the CSV export gives, and CM-01, CM-04 and OP-04 must reach
the same findings from Jira as from the CSV.
"""

from __future__ import annotations

import dataclasses
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest
from pydantic import ValidationError

from itgc.adapters.capabilities import ChangeTicket
from itgc.adapters.csv_reports import ChangeTicketCsv, CsvReport
from itgc.adapters.jira import (
    JiraChangeTicketSource,
    JiraDataError,
    LiveJiraTransport,
    ReadOnlyViolation,
    jql_for,
)
from itgc.adapters.sources import SourceBundle, build_sources
from itgc.config import JiraChangeTickets, RunConfig
from itgc.controls._shared.changes import Change, ticket_pattern
from itgc.engine.runner import RunResult, run
from itgc.ipe.evidence_store import EvidenceStore

SITE = "https://kestrel.atlassian.net"
SEARCH_PAGE = 7  # the fake server ignores maxResults so several pages are returned
HISTORY_PAGE = 1
STATUS_TO_JIRA = {"Open": "Open", "Approved": "Approved", "Implemented": "Implemented",
                  "Closed": "Done", "Rejected": "Declined", "Cancelled": "Canceled"}
EMERGENCY_FIELD, CI_FIELD = "customfield_10101", "customfield_10102"
CONTROLS = ["CM-01", "CM-04", "OP-04"]


def jira_cfg(**over: Any) -> JiraChangeTickets:
    data: dict[str, Any] = {
        "projects": ["CHG"],
        "fields": {"change_type": "issuetype", "repository": "components",
                   "emergency_reason": EMERGENCY_FIELD, "configuration_item": CI_FIELD},
        "statuses": {v: k for k, v in STATUS_TO_JIRA.items()},
    }
    data.update(over)
    return JiraChangeTickets.model_validate(data)


def jira_ts(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%S.000%z")


def user(email: str, hidden: bool = False) -> dict[str, Any]:
    u = {"accountId": "acct-" + email.split("@")[0], "displayName": email.split("@")[0]}
    return u if hidden else {**u, "emailAddress": email}


class FakeJira:
    """Jira Cloud's search/jql and changelog endpoints over a list of tickets."""

    project = "CHG"

    def key_of(self, t: Any) -> str:
        return str(t.ticket_id)

    def created_of(self, t: Any) -> datetime:
        return t.created_at  # type: ignore[no-any-return]

    def __init__(self, tickets: list[Any], hidden: set[str] = frozenset(),
                 extra_fields: dict[str, dict[str, Any]] | None = None) -> None:
        self.tickets = tickets
        self.hidden = hidden
        self.extra = extra_fields or {}
        self.requests: list[httpx.Request] = []

    def u(self, email: str) -> dict[str, Any]:
        return user(email, email in self.hidden)

    def issue(self, t: ChangeTicket) -> dict[str, Any]:
        fields = {
            "summary": t.summary,
            "status": {"name": STATUS_TO_JIRA[t.status]},
            "created": jira_ts(t.created_at),
            "reporter": self.u(t.requested_by_email),
            "issuetype": {"name": t.change_type},
            "components": [{"name": t.repository}] if t.repository else [],
            EMERGENCY_FIELD: t.emergency_reason,
            CI_FIELD: {"value": t.configuration_item} if t.configuration_item else None,
            **self.extra.get(t.ticket_id, {}),
        }
        return {"id": t.ticket_id.split("-")[1], "key": t.ticket_id, "fields": fields}

    def history(self, t: ChangeTicket) -> list[dict[str, Any]]:
        h = [{"id": "1", "author": self.u(t.requested_by_email), "created": jira_ts(t.created_at),
              "items": [{"field": "status", "fromString": "Open",
                         "toString": "Waiting for approval"}]}]
        if t.approved_by_email and t.approved_at:
            h.append({"id": "2", "author": self.u(t.approved_by_email),
                      "created": jira_ts(t.approved_at),
                      "items": [{"field": "status", "fromString": "Waiting for approval",
                                 "toString": "Approved"}]})
        return h

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        assert request.method == "GET"
        assert request.headers["Authorization"].startswith("Basic ")
        q = {k: v[0] for k, v in parse_qs(urlsplit(str(request.url)).query).items()}
        path = request.url.path
        if path == "/rest/api/3/myself":
            return httpx.Response(200, json={"accountId": "acct-auditor",
                                             "emailAddress": "auditor@example.com"})
        if path == "/rest/api/3/search/jql":
            m = re.search(r'created >= "([\d-]+)" AND created < "([\d-]+)"', q["jql"])
            assert m and f'project in ("{self.project}")' in q["jql"]
            lo, hi = date.fromisoformat(m[1]), date.fromisoformat(m[2])
            hits = sorted((t for t in self.tickets if lo <= self.created_of(t).date() < hi),
                          key=lambda t: int(self.key_of(t).split("-")[1]))
            start = int(q.get("nextPageToken", "0"))
            page = hits[start:start + SEARCH_PAGE]
            body: dict[str, Any] = {"issues": [self.issue(t) for t in page]}
            if start + SEARCH_PAGE < len(hits):
                body["nextPageToken"] = str(start + SEARCH_PAGE)
            else:
                body["isLast"] = True
            return httpx.Response(200, json=body)
        m = re.fullmatch(r"/rest/api/3/issue/([A-Z]+-\d+)/changelog", path)
        if m:
            t = next(x for x in self.tickets if self.key_of(x) == m[1])
            h = self.history(t)
            start = int(q["startAt"])
            return httpx.Response(200, json={
                "startAt": start, "maxResults": HISTORY_PAGE, "total": len(h),
                "isLast": start + HISTORY_PAGE >= len(h),
                "values": h[start:start + HISTORY_PAGE]})
        return httpx.Response(404, json={"errorMessages": [f"no route {path}"]})

    def transport(self) -> LiveJiraTransport:
        return LiveJiraTransport(SITE, "auditor@example.com", "token",
                                 transport=httpx.MockTransport(self.handler))


@pytest.fixture(scope="module")
def csv_tickets(demo_cfg: RunConfig, tmp_path_factory: pytest.TempPathFactory
                ) -> list[ChangeTicket]:
    store = EvidenceStore(tmp_path_factory.mktemp("csv"), "demo")
    path = demo_cfg.resolve(demo_cfg.sources.change_tickets)
    assert path
    return ChangeTicketCsv(CsvReport(path, store, "client/change_tickets.csv")).tickets().value


def source(fake: FakeJira, cfg: RunConfig, store: EvidenceStore,
           jc: JiraChangeTickets | None = None,
           account_emails: CsvReport | None = None) -> JiraChangeTicketSource:
    return JiraChangeTicketSource(fake.transport(), store, SITE, jc or jira_cfg(), cfg.period,
                                  account_emails)


def test_jira_returns_the_same_tickets_as_the_csv_export(
        demo_cfg: RunConfig, csv_tickets: list[ChangeTicket], tmp_path: Path) -> None:
    fake = FakeJira(csv_tickets)
    store = EvidenceStore(tmp_path, "live")
    got = source(fake, demo_cfg, store).tickets()
    assert got.value == sorted(csv_tickets, key=lambda t: t.ticket_id)
    searches = [r for r in fake.requests if r.url.path.endswith("/search/jql")]
    assert len(searches) == -(-len(csv_tickets) // SEARCH_PAGE) > 1
    # Evidence: raw responses saved and hashed; the window covers the audit period.
    ev = got.evidence
    assert ev.adapter == "jira" and ev.record_count == len(csv_tickets)
    assert ev.caller_identity == "auditor@example.com"
    assert ev.parameters["created_from"] == "2025-07-03"
    assert ev.parameters["created_to"] == "2026-10-30"
    assert 'project in ("CHG")' in ev.parameters["jql"]
    raw = json.loads((tmp_path / ev.raw_path).read_bytes())
    assert sum(len(p["issues"]) for p in raw["search_pages"]) == len(csv_tickets)
    assert set(raw["changelogs"]) == {t.ticket_id for t in csv_tickets}


def test_change_controls_reach_the_same_findings_from_jira(
        demo_cfg: RunConfig, csv_tickets: list[ChangeTicket], tmp_path: Path) -> None:
    def findings(r: RunResult) -> dict[str, object]:
        return {c.control_id: (c.conclusion.value,
                               sorted((x.check_id, x.result.value) for x in c.ipe_results),
                               sorted((d.attribute_id, d.occurrence_key, d.sub_item, d.condition)
                                      for d in c.deviations))
                for c in r.controls}

    fake = FakeJira(csv_tickets)

    def jira_sources(cfg: RunConfig, store: EvidenceStore) -> SourceBundle:
        bundle = build_sources(cfg, store, demo=True)
        return dataclasses.replace(bundle, change_tickets=source(fake, cfg, store))

    from_csv = run(demo_cfg, demo=True, out_dir=tmp_path / "csv", control_ids=CONTROLS)
    from_jira = run(demo_cfg, demo=True, out_dir=tmp_path / "jira", control_ids=CONTROLS,
                    sources_factory=jira_sources)
    assert findings(from_jira) == findings(from_csv)
    assert any(c.deviations for c in from_jira.controls)  # the demo exceptions still show
    manifest = json.loads((from_jira.run_dir / "run_manifest.json").read_text(encoding="utf-8"))
    assert any(e["adapter"] == "jira" for e in manifest["evidence"])


def test_unmapped_status_and_change_type_stop_the_run(
        demo_cfg: RunConfig, csv_tickets: list[ChangeTicket], tmp_path: Path) -> None:
    statuses = {v: k for k, v in STATUS_TO_JIRA.items() if k != "Rejected"}
    jc = jira_cfg(statuses=statuses, change_types={"Normal": "Normal", "Standard": "Standard"})
    with pytest.raises(JiraDataError) as e:
        source(FakeJira(csv_tickets), demo_cfg, EvidenceStore(tmp_path, "live"), jc).tickets()
    assert "statuses not mapped" in str(e.value) and "Declined" in str(e.value)
    assert "change types (field issuetype) not mapped" in str(e.value)
    assert "Emergency" in str(e.value)


def test_hidden_emails_need_the_account_email_file(
        demo_cfg: RunConfig, csv_tickets: list[ChangeTicket], tmp_path: Path) -> None:
    approver = next(t.approved_by_email for t in csv_tickets if t.approved_by_email)
    assert approver
    fake = FakeJira(csv_tickets, hidden={approver})
    with pytest.raises(JiraDataError, match="email Jira does not show"):
        source(fake, demo_cfg, EvidenceStore(tmp_path / "a", "live")).tickets()

    emails = tmp_path / "jira_account_emails.csv"
    emails.write_text(f"account_id,email\n{user(approver)['accountId']},{approver}\n",
                      encoding="utf-8")
    store = EvidenceStore(tmp_path / "b", "live")
    got = source(fake, demo_cfg, store,
                 account_emails=CsvReport(emails, store, "client/jira_account_emails.csv"))
    assert got.tickets().value == sorted(csv_tickets, key=lambda t: t.ticket_id)


def test_approval_from_fields(demo_cfg: RunConfig, tmp_path: Path) -> None:
    created = datetime.fromisoformat("2026-01-05T10:00:00+00:00")
    approved = datetime.fromisoformat("2026-01-06T09:30:00+00:00")
    t = ChangeTicket("CHG-1", "Fix", "Normal", "ledger-api", "dev@x.example", created,
                     "boss@x.example", approved, "Closed")
    fake = FakeJira([t], extra_fields={"CHG-1": {
        "customfield_1": user("boss@x.example"), "customfield_2": jira_ts(approved)}})
    jc = jira_cfg(approval={"method": "fields", "approver_field": "customfield_1",
                            "approved_at_field": "customfield_2"})
    got = source(fake, demo_cfg, EvidenceStore(tmp_path, "live"), jc).tickets()
    assert got.value == [t]
    assert not any("changelog" in r.url.path for r in fake.requests)


def test_first_approval_wins_and_automation_approval_is_incomplete(
        demo_cfg: RunConfig, tmp_path: Path) -> None:
    created = datetime.fromisoformat("2026-01-05T10:00:00+00:00")
    first = datetime.fromisoformat("2026-01-06T09:00:00+00:00")
    t = ChangeTicket("CHG-7", "Fix", "Normal", None, "dev@x.example", created,
                     "boss@x.example", first, "Closed")

    class Twice(FakeJira):
        def history(self, t: ChangeTicket) -> list[dict[str, Any]]:
            later = {"id": "3", "author": user("other@x.example"),
                     "created": "2026-02-01T00:00:00.000+0000",
                     "items": [{"field": "status", "toString": "Approved"}]}
            return [later, *super().history(t)]

    got = source(Twice([t]), demo_cfg, EvidenceStore(tmp_path / "a", "live")).tickets()
    assert (got.value[0].approved_by_email, got.value[0].approved_at) == ("boss@x.example",
                                                                          first)

    class Automation(FakeJira):
        def history(self, t: ChangeTicket) -> list[dict[str, Any]]:
            return [{"id": "9", "created": jira_ts(first),
                     "items": [{"field": "status", "toString": "Approved"}]}]

    got = source(Automation([t]), demo_cfg, EvidenceStore(tmp_path / "b", "live")).tickets()
    assert got.value[0].approved_by_email is None and got.value[0].approved_at == first


def test_search_that_repeats_a_page_token_is_not_complete(
        demo_cfg: RunConfig, tmp_path: Path) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/myself"):
            return httpx.Response(200, json={"accountId": "a"})
        return httpx.Response(200, json={"issues": [], "nextPageToken": "same"})

    t = LiveJiraTransport(SITE, "a@b.example", "t", transport=httpx.MockTransport(handler))
    src = JiraChangeTicketSource(t, EvidenceStore(tmp_path, "live"), SITE, jira_cfg(),
                                 demo_cfg.period)
    with pytest.raises(JiraDataError, match="same page token"):
        src.tickets()


def test_client_is_read_only_and_needs_env_credentials(
        monkeypatch: pytest.MonkeyPatch) -> None:
    t = LiveJiraTransport(SITE, "a@b.example", "t",
                          transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    for method in ("POST", "PUT", "DELETE", "patch"):
        with pytest.raises(ReadOnlyViolation):
            t.request(method, "/rest/api/3/issue/CHG-1")
    monkeypatch.delenv("JIRA_EMAIL", raising=False)
    monkeypatch.delenv("JIRA_API_TOKEN", raising=False)
    with pytest.raises(RuntimeError, match="JIRA_EMAIL and JIRA_API_TOKEN"):
        LiveJiraTransport(SITE)
    monkeypatch.setenv("JIRA_EMAIL", "a@b.example")
    monkeypatch.setenv("JIRA_API_TOKEN", "secret")
    LiveJiraTransport(SITE)


def test_rich_text_and_option_fields_are_read_as_text(
        demo_cfg: RunConfig, tmp_path: Path) -> None:
    created = datetime.fromisoformat("2026-03-01T08:00:00+00:00")
    t = ChangeTicket("CHG-3", "Hotfix", "Emergency", "recon-service", "dev@x.example", created,
                     None, None, "Open", "Close blocked", "nightly-recon")
    adf = {"type": "doc", "content": [{"type": "paragraph", "content": [
        {"type": "text", "text": "Close "}, {"type": "text", "text": "blocked"}]}]}
    fake = FakeJira([t], extra_fields={"CHG-3": {EMERGENCY_FIELD: adf}})
    got = source(fake, demo_cfg, EvidenceStore(tmp_path, "live")).tickets()
    assert got.value == [t]


def test_jql_and_config_rules(demo_cfg: RunConfig) -> None:
    jc = jira_cfg(projects=["CHG", "OPS"], jql="issuetype = Change")
    assert jql_for(jc, "2025-07-03", "2026-10-31") == (
        'project in ("CHG", "OPS") AND created >= "2025-07-03" AND created < "2026-10-31" '
        "AND (issuetype = Change) ORDER BY key ASC")
    base = demo_cfg.model_dump(mode="json", exclude={"base_dir", "source_sha256"})
    jira = {"url": SITE, "change_tickets": {"projects": ["ITCM"], "statuses": {"Done": "Closed"}}}
    with pytest.raises(ValidationError, match="configured twice"):
        RunConfig.model_validate({**base, "jira": jira})
    cfg = RunConfig.model_validate({**base, "jira": jira,
                                    "sources": {**base["sources"], "change_tickets": None}})
    assert cfg.ticket_key_prefixes() == ["ITCM"]
    assert demo_cfg.ticket_key_prefixes() == ["CHG"]
    for bad, msg in [({"url": "http://x"}, "https://"),
                     ({"change_tickets": jira["change_tickets"]}, "jira.url is required"),
                     ({"url": SITE, "change_tickets": {"projects": ["X"],
                                                       "statuses": {"Done": "Finished"}}},
                      "statuses map to unknown"),
                     ({"url": SITE, "change_tickets": {"projects": ["X"],
                                                       "change_types": {"Hot": "Urgent"}}},
                      "change_types map to unknown"),
                     ({"url": SITE, "change_tickets": {"projects": ["X"], "approval": {
                         "method": "fields"}}}, "approver_field"),
                     ({"url": SITE, "change_tickets": {"projects": ["X"], "approval": {
                         "statuses": []}}}, "at least one status")]:
        with pytest.raises(ValidationError, match=msg):
            RunConfig.model_validate({**base, "jira": bad,
                                      "sources": {**base["sources"], "change_tickets": None}})


def test_ticket_keys_follow_the_configured_prefixes() -> None:
    def refs(text: str, prefixes: list[str]) -> list[str]:
        c = Change(key="r#1", repo="r", kind="Pull request", ref="#1", number=1, title=text,
                   author="a", merged_at=datetime.fromisoformat("2026-01-01T00:00:00+00:00"),
                   branch_sha="x", tested_sha="x", ticket_text=text,
                   ticket_re=ticket_pattern(prefixes))
        return c.ticket_refs

    text = "ITCM-12: fix UTF-8 import, see chg-7 and OPS-3; SHA-256 unchanged"
    assert refs(text, ["CHG"]) == ["CHG-7"]
    assert refs(text, ["ITCM", "OPS"]) == ["ITCM-12", "OPS-3"]
    assert refs("ITCM-1 and IT-2", ["IT", "ITCM"]) == ["ITCM-1", "IT-2"]


def test_live_runs_read_change_tickets_from_jira_when_configured(
        demo_cfg: RunConfig, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from itgc.adapters.sources import _change_tickets

    monkeypatch.setenv("JIRA_EMAIL", "a@b.example")
    monkeypatch.setenv("JIRA_API_TOKEN", "secret")
    base = demo_cfg.model_dump(mode="json", exclude={"base_dir", "source_sha256"})
    jira = {"url": SITE, "change_tickets": {"projects": ["CHG"],
                                            "account_emails": "client/emails.csv"}}
    cfg = RunConfig.model_validate({**base, "jira": jira,
                                    "sources": {**base["sources"], "change_tickets": None}})
    cfg = cfg.model_copy(update={"base_dir": tmp_path})
    store = EvidenceStore(tmp_path / "run", "live")
    src = _change_tickets(cfg, store, None, demo=False)
    assert isinstance(src, JiraChangeTicketSource) and src.account_emails is not None
    assert src.account_emails.path == tmp_path / "client" / "emails.csv"
    # The bundled demo always uses its CSV export, even if Jira is configured.
    assert not isinstance(_change_tickets(cfg, store, None, demo=True), JiraChangeTicketSource)
