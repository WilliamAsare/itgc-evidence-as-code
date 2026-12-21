"""Jira Cloud adapter for change tickets and access requests.

Implements ChangeTicketSource (CM-01, CM-04, OP-04), AccessRequestSource
(AC-04) and IncidentSource (OP-01, OP-02, OP-03, OP-05), so the controls that
read the client's CSV exports can read Jira directly. The extraction is the IPE:

- One JQL search per source over the configured projects, for a created-date window that
  covers the audit period plus a lookback and lookahead. The JQL, window and
  field mapping are recorded as the evidence parameters, so the existing ticket
  export integrity check (window covers the period, unique IDs, complete
  approvals) applies unchanged.
- With the default `transition` approval method, each issue's change history is
  read too: approval is the first move into an approval status, made by the
  approver, at the time Jira recorded. Users cannot edit that history, unlike a
  free-text "approved by" field.
- Search pages and change histories are saved together, exactly as returned,
  as one evidence file with its SHA-256, before anything is parsed.

Jira values the controls cannot interpret (a status, change type, system or
account type missing from the configured mapping, a user whose email is hidden
and not in the account email file) stop the run before any testing, naming the
values to map.

The client is GET-only, like the GitHub adapter. Credentials come from the
JIRA_EMAIL and JIRA_API_TOKEN environment variables, never from configuration.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, ClassVar, Generic, Protocol, TypeVar
from urllib.parse import urlsplit

import httpx

from itgc.adapters.aws_iam import _dt
from itgc.adapters.capabilities import AccessRequest, ChangeTicket, Incident
from itgc.adapters.csv_reports import CsvReport, _Row
from itgc.config import (
    AuditPeriod,
    JiraAccessRequests,
    JiraApproval,
    JiraApprovedExtract,
    JiraChangeTickets,
    JiraIncidents,
    JiraIssueExtract,
)
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import Sourced

SEARCH = "/rest/api/3/search/jql"
PAGE_SIZE = 100
MAX_PAGES = 10_000
"""Safety stop for a server that keeps returning page tokens."""


class ReadOnlyViolation(RuntimeError):
    pass


class JiraDataError(RuntimeError):
    """Jira returned values the configuration does not say how to interpret."""


class JiraTransport(Protocol):
    def get(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response: ...


class LiveJiraTransport:
    """GET-only client for Jira Cloud. Basic auth with an Atlassian API token."""

    def __init__(self, base_url: str, email: str | None = None, token: str | None = None,
                 *, transport: httpx.BaseTransport | None = None) -> None:
        email = email or os.environ.get("JIRA_EMAIL")
        token = token or os.environ.get("JIRA_API_TOKEN")
        if not email or not token:
            raise RuntimeError("JIRA_EMAIL and JIRA_API_TOKEN must be set (an API token for a "
                               "user who can browse the change projects is sufficient)")
        basic = base64.b64encode(f"{email}:{token}".encode()).decode()
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"Authorization": f"Basic {basic}", "Accept": "application/json",
                     "User-Agent": "itgc-evidence-as-code"},
            timeout=30.0, transport=transport)

    def request(self, method: str, path: str, **kw: Any) -> httpx.Response:
        if method.upper() != "GET":
            raise ReadOnlyViolation(f"blocked non-GET Jira request: {method} {path}")
        resp = self._client.request("GET", path, **kw)
        resp.raise_for_status()
        return resp

    def get(self, path: str, params: dict[str, Any] | None = None) -> httpx.Response:
        return self.request("GET", path, params=params)


class AccountEmailRow(_Row):
    account_id: str
    email: str


def jql_for(cfg: JiraIssueExtract, created_from: str, created_to_exclusive: str) -> str:
    projects = ", ".join(f'"{p}"' for p in cfg.projects)
    jql = (f'project in ({projects}) AND created >= "{created_from}" '
           f'AND created < "{created_to_exclusive}"')
    if cfg.jql:
        jql += f" AND ({cfg.jql})"
    return jql + " ORDER BY key ASC"


def _text(value: Any) -> str | None:
    """A field value as text: strings, options ({value}), named objects ({name}), lists."""
    if value is None:
        return None
    if isinstance(value, str):
        return value.strip() or None
    if isinstance(value, dict):
        for k in ("value", "name", "displayName", "key"):
            if value.get(k):
                return str(value[k]).strip() or None
        if value.get("type") == "doc":  # Atlassian Document Format (rich text)
            return _adf_text(value) or None
        return None
    if isinstance(value, list):
        parts = [t for t in (_text(v) for v in value) if t]
        return ", ".join(parts) or None
    return str(value)


def _items(value: Any) -> tuple[str, ...]:
    """A multi-value field as items: list entries, or text split on ; and new lines."""
    if isinstance(value, list):
        return tuple(t for t in (_text(v) for v in value) if t)
    text = _text(value) or ""
    return tuple(x.strip() for x in text.replace("\n", ";").split(";") if x.strip())


def _adf_text(node: dict[str, Any]) -> str:
    if node.get("type") == "text":
        return str(node.get("text", ""))
    if node.get("type") == "hardBreak":
        return "\n"
    # Blocks (children of the document, list items...) on separate lines; inline text joined.
    kids = node.get("content", []) or []
    blocks = any(c.get("type") != "text" and c.get("type") != "hardBreak" for c in kids)
    return ("\n" if blocks else "").join(_adf_text(c) for c in kids).strip()


T = TypeVar("T")


class _Interpreter:
    """Maps Jira values to the tool's vocabulary and collects what cannot be mapped."""

    def __init__(self, section: str, emails: dict[str, str]) -> None:
        self.section = section
        self.emails = emails
        self.unmapped: dict[str, set[str]] = {}
        self.users: set[str] = set()

    def mapped(self, what: str, setting: str, mapping: dict[str, str], raw: str
               ) -> str | None:
        hit = mapping.get(raw)
        if hit is None:
            self.unmapped.setdefault(f"{what} not mapped under jira.{self.section}.{setting}",
                                     set()).add(raw or "(blank)")
        return hit

    def email(self, user: Any, what: str, key: str) -> str | None:
        if not user:
            return None
        if user.get("emailAddress"):
            return str(user["emailAddress"]).lower()
        acct = str(user.get("accountId", ""))
        if acct in self.emails:
            return self.emails[acct]
        self.users.add(f"{user.get('displayName', '?')} (account {acct}; {what} on {key})")
        return None

    def raise_if_any(self, label: str) -> None:
        msgs = [f"{k}: {', '.join(sorted(v))}" for k, v in sorted(self.unmapped.items())]
        if self.users:
            msgs.append("users whose email Jira does not show; add them to "
                        f"jira.{self.section}.account_emails: " + "; ".join(sorted(self.users)))
        if msgs:
            raise JiraDataError(f"Jira {label} cannot be interpreted, so the controls were "
                                "not tested: " + " | ".join(msgs))


@dataclass
class _JiraIssueSource(Generic[T]):
    """One audited Jira extraction: search, issue histories, evidence, interpretation."""

    transport: JiraTransport
    store: EvidenceStore
    site_url: str
    cfg: JiraIssueExtract
    period: AuditPeriod
    account_emails: CsvReport | None = None
    _cache: dict[str, Sourced[list[T]]] = field(default_factory=dict)

    section: ClassVar[str]  # config section under jira:, e.g. change_tickets
    label: ClassVar[str]  # e.g. "change tickets"
    window_keys: ClassVar[tuple[str, str]] = ("created_from", "created_to")
    """Evidence parameter names for the extract window, as the export integrity check reads."""

    # ------------------------------------------------------------ per source
    def _record_fields(self) -> list[str | None]:
        raise NotImplementedError

    def _record(self, key: str, fl: dict[str, Any], status: str | None,
                approver: str | None, approved_at: datetime | None,
                it: _Interpreter) -> T | None:
        """The record, or None if a value could not be interpreted (it recorded why)."""
        raise NotImplementedError

    def _id(self, record: T) -> str:
        raise NotImplementedError

    # ---------------------------------------------------------------- extract
    def _load(self) -> Sourced[list[T]]:
        if "r" in self._cache:
            hit = self._cache["r"]
            self.store.tag_active(hit.evidence)
            return hit
        started = datetime.now(UTC)
        frm = self.period.start - timedelta(days=self.cfg.created_lookback_days)
        to = self.period.end + timedelta(days=self.cfg.created_lookahead_days)
        jql = jql_for(self.cfg, frm.isoformat(), (to + timedelta(days=1)).isoformat())
        caller = self._caller()
        pages, urls = self._search(jql)
        issues = [i for page in pages for i in page.get("issues", [])]
        a = self._approval_cfg()
        changelogs = ({i["key"]: self._changelog(i["key"]) for i in issues}
                      if a and a.method == "transition" else {})
        completed = datetime.now(UTC)
        raw = json_bytes({"search_pages": pages, "changelogs": changelogs})
        host = urlsplit(self.site_url).hostname or self.site_url
        ev = self.store.capture(
            relpath=f"jira/{self.section}.json", raw=raw,
            source_system=f"Jira Cloud ({host}), project(s) {', '.join(self.cfg.projects)}",
            adapter="jira",
            call=f"GET {SEARCH} ({len(pages)} page(s)): " + " ; ".join(urls)
                 + (f" ; GET /rest/api/3/issue/<key>/changelog for {len(changelogs)} issue(s)"
                    if changelogs else ""),
            parameters={"jql": jql, "projects": list(self.cfg.projects),
                        self.window_keys[0]: frm.isoformat(),
                        self.window_keys[1]: to.isoformat(),
                        "statuses": "all", "fields": self._fields(),
                        **({"approval_method": a.method,
                            "approval_statuses": list(a.statuses)} if a else {}),
                        "timezone": "JQL dates use the API user's Jira time zone"},
            started_at=started, completed_at=completed, record_count=len(issues),
            source_as_of=completed, caller_identity=caller,
            notes=("Created-date window widened by "
                   f"{self.cfg.created_lookback_days} day(s) before and "
                   f"{self.cfg.created_lookahead_days} after the audit period."))
        self.store.tag_active(ev)
        records = self._parse(issues, changelogs, self._account_emails())
        out: Sourced[list[T]] = Sourced(records, ev)
        self._cache["r"] = out
        return out

    def _approval_cfg(self) -> JiraApproval | None:
        return self.cfg.approval if isinstance(self.cfg, JiraApprovedExtract) else None

    def _fields(self) -> list[str]:
        a = self._approval_cfg()
        wanted = ["summary", "status", "created", "reporter", *self._record_fields(),
                  *((a.approver_field, a.approved_at_field) if a else ())]
        return list(dict.fromkeys(x for x in wanted if x))

    def _caller(self) -> str:
        me = self.transport.get("/rest/api/3/myself").json()
        return str(me.get("emailAddress") or me.get("accountId") or "unknown")

    def _search(self, jql: str) -> tuple[list[dict[str, Any]], list[str]]:
        pages: list[dict[str, Any]] = []
        urls: list[str] = []
        token: str | None = None
        seen: set[str] = set()
        for _ in range(MAX_PAGES):
            params: dict[str, Any] = {"jql": jql, "fields": ",".join(self._fields()),
                                      "maxResults": PAGE_SIZE}
            if token:
                params["nextPageToken"] = token
            resp = self.transport.get(SEARCH, params)
            urls.append(str(resp.request.url))
            body = resp.json()
            pages.append(body)
            token = body.get("nextPageToken")
            if body.get("isLast") or not token:
                return pages, urls
            if token in seen:
                raise JiraDataError("Jira search returned the same page token twice; the "
                                    "extraction cannot be shown to be complete")
            seen.add(token)
        raise JiraDataError(f"Jira search did not finish within {MAX_PAGES} pages")

    def _changelog(self, key: str) -> list[dict[str, Any]]:
        pages: list[dict[str, Any]] = []
        start = 0
        for _ in range(MAX_PAGES):
            body = self.transport.get(f"/rest/api/3/issue/{key}/changelog",
                                      {"startAt": start, "maxResults": PAGE_SIZE}).json()
            pages.append(body)
            values = body.get("values", [])
            start += len(values)
            if body.get("isLast", True) or not values:
                return pages
        raise JiraDataError(f"change history of {key} did not finish within {MAX_PAGES} pages")

    def _account_emails(self) -> dict[str, str]:
        if self.account_emails is None:
            return {}
        rows = self.account_emails.load(AccountEmailRow).value
        return {r.account_id: r.email.lower() for r in rows}

    # ------------------------------------------------------------------ parse
    def _parse(self, issues: list[dict[str, Any]], changelogs: dict[str, list[dict[str, Any]]],
               emails: dict[str, str]) -> list[T]:
        it = _Interpreter(self.section, emails)
        a = self._approval_cfg()
        out: list[T] = []
        for i in issues:
            key, fl = i["key"], i.get("fields", {})
            status = it.mapped("statuses", "statuses", self.cfg.statuses,
                               _text(fl.get("status")) or "")
            approver: str | None = None
            approved_at: datetime | None = None
            if a is None:
                pass
            elif a.method == "transition":
                author, approved_at = self._approval_from_history(changelogs.get(key, []), a)
                approver = it.email(author, "approver", key)
            else:
                assert a.approver_field and a.approved_at_field
                approver = it.email(fl.get(a.approver_field), "approver", key)
                approved_at = _dt(fl.get(a.approved_at_field))
            rec = self._record(key, fl, status, approver, approved_at, it)
            if rec is not None:
                out.append(rec)
        it.raise_if_any(self.label)
        return sorted(out, key=self._id)

    def _approval_from_history(self, pages: list[dict[str, Any]], a: JiraApproval
                               ) -> tuple[dict[str, Any] | None, datetime | None]:
        """The author and time of the first move into an approval status."""
        wanted = {s.lower() for s in a.statuses}
        entries = sorted((h for p in pages for h in p.get("values", [])),
                         key=lambda h: _dt(h.get("created")) or datetime.max.replace(tzinfo=UTC))
        for h in entries:
            for item in h.get("items", []):
                if item.get("field") == "status" and str(
                        item.get("toString", "")).lower() in wanted:
                    return h.get("author") or {}, _dt(h.get("created"))
        return None, None


@dataclass
class JiraChangeTicketSource(_JiraIssueSource[ChangeTicket]):
    """Change tickets (ChangeTicketSource) for CM-01, CM-04 and OP-04."""

    cfg: JiraChangeTickets
    section: ClassVar[str] = "change_tickets"
    label: ClassVar[str] = "change tickets"

    def tickets(self) -> Sourced[list[ChangeTicket]]:
        return self._load()

    def _record_fields(self) -> list[str | None]:
        f = self.cfg.fields
        return [f.change_type, f.repository, f.emergency_reason, f.configuration_item]

    def _id(self, record: ChangeTicket) -> str:
        return record.ticket_id

    def _record(self, key: str, fl: dict[str, Any], status: str | None,
                approver: str | None, approved_at: datetime | None,
                it: _Interpreter) -> ChangeTicket | None:
        f = self.cfg.fields
        ctype = it.mapped(f"change types (field {f.change_type})", "change_types",
                          self.cfg.change_types, _text(fl.get(f.change_type)) or "")
        requested_by = it.email(fl.get("reporter"), "reporter", key)
        created = _dt(fl.get("created"))
        if status is None or ctype is None or requested_by is None or created is None:
            return None
        return ChangeTicket(
            ticket_id=key, summary=_text(fl.get("summary")) or "", change_type=ctype,
            repository=_text(fl.get(f.repository)) if f.repository else None,
            requested_by_email=requested_by, created_at=created,
            approved_by_email=approver, approved_at=approved_at, status=status,
            emergency_reason=_text(fl.get(f.emergency_reason)) if f.emergency_reason else None,
            configuration_item=_text(fl.get(f.configuration_item))
            if f.configuration_item else None)


@dataclass
class JiraAccessRequestSource(_JiraIssueSource[AccessRequest]):
    """Access requests (AccessRequestSource) for AC-04."""

    cfg: JiraAccessRequests
    section: ClassVar[str] = "access_requests"
    label: ClassVar[str] = "access requests"

    def requests(self) -> Sourced[list[AccessRequest]]:
        return self._load()

    def _record_fields(self) -> list[str | None]:
        f = self.cfg.fields
        return [f.system, f.account_name, f.account_type, f.access_requested, f.requested_for]

    def _id(self, record: AccessRequest) -> str:
        return record.request_id

    def _record(self, key: str, fl: dict[str, Any], status: str | None,
                approver: str | None, approved_at: datetime | None,
                it: _Interpreter) -> AccessRequest | None:
        f = self.cfg.fields
        system = it.mapped(f"systems (field {f.system})", "systems", self.cfg.systems,
                           _text(fl.get(f.system)) or "")
        atype = it.mapped(f"account types (field {f.account_type})", "account_types",
                          self.cfg.account_types, _text(fl.get(f.account_type)) or "")
        account = _text(fl.get(f.account_name))
        if not account:
            it.unmapped.setdefault(f"requests with no account name (field {f.account_name})",
                                   set()).add(key)
        requested_for = it.email(fl.get(f.requested_for), "requested for", key)
        if not fl.get(f.requested_for):
            it.unmapped.setdefault(f"requests with no requested-for user (field "
                                   f"{f.requested_for})", set()).add(key)
        created = _dt(fl.get("created"))
        if (status is None or system is None or atype is None or not account
                or requested_for is None or created is None):
            return None
        return AccessRequest(
            request_id=key, system=system, account_name=account, account_type=atype,
            requested_for_email=requested_for,
            access_requested=_items(fl.get(f.access_requested)), requested_at=created,
            approved_by_email=approver, approved_at=approved_at, status=status)


@dataclass
class JiraIncidentSource(_JiraIssueSource[Incident]):
    """IT incidents (IncidentSource) for OP-01, OP-02, OP-03 and OP-05.

    The resolution time comes from a date-time field, by default resolutiondate, which
    Jira sets itself when a resolution is set. A blank priority is kept as unassigned
    (OP-05 tests that); any other priority must be mapped to P1-P4.
    """

    cfg: JiraIncidents
    section: ClassVar[str] = "incidents"
    label: ClassVar[str] = "incidents"
    window_keys: ClassVar[tuple[str, str]] = ("opened_from", "opened_to")

    def incidents(self) -> Sourced[list[Incident]]:
        return self._load()

    def _record_fields(self) -> list[str | None]:
        f = self.cfg.fields
        return [f.category, f.priority, f.system, f.related_ref, f.root_cause, f.resolved_at,
                f.reported_by, f.assigned_to]

    def _id(self, record: Incident) -> str:
        return record.incident_id

    def _record(self, key: str, fl: dict[str, Any], status: str | None,
                approver: str | None, approved_at: datetime | None,
                it: _Interpreter) -> Incident | None:
        f = self.cfg.fields
        category = _text(fl.get(f.category))
        if not category:
            it.unmapped.setdefault(f"incidents with no category (field {f.category})",
                                   set()).add(key)
        raw_priority = _text(fl.get(f.priority))
        priority = (it.mapped(f"priorities (field {f.priority})", "priorities",
                              self.cfg.priorities, raw_priority) if raw_priority else None)
        opened = _dt(fl.get("created"))
        reported = it.email(fl.get(f.reported_by), "reporter", key)
        assigned = it.email(fl.get(f.assigned_to), "assignee", key)
        if (status is None or not category or opened is None
                or (raw_priority and priority is None)):
            return None
        return Incident(
            incident_id=key, title=_text(fl.get("summary")) or "", category=category,
            priority=priority, system=_text(fl.get(f.system)) if f.system else None,
            related_ref=_text(fl.get(f.related_ref)) if f.related_ref else None,
            opened_at=opened, resolved_at=_dt(fl.get(f.resolved_at)), status=status,
            root_cause=_text(fl.get(f.root_cause)) if f.root_cause else None,
            reported_by_email=reported, assigned_to_email=assigned)
