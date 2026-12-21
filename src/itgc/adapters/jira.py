"""Jira Cloud adapter for change tickets (implements ChangeTicketSource).

The same controls that read the client's change ticket CSV export (CM-01, CM-04,
OP-04) can read Jira directly. The extraction is the IPE:

- One JQL search over the configured projects, for a created-date window that
  covers the audit period plus a lookback and lookahead. The JQL, window and
  field mapping are recorded as the evidence parameters, so the existing ticket
  export integrity check (window covers the period, unique IDs, complete
  approvals) applies unchanged.
- With the default `transition` approval method, each ticket's change history is
  read too: approval is the first move into an approval status, made by the
  approver, at the time Jira recorded. Users cannot edit that history, unlike a
  free-text "approved by" field.
- Search pages and change histories are saved together, exactly as returned,
  as one evidence file with its SHA-256, before anything is parsed.

Jira values the controls cannot interpret (a status or change type missing from
the configured mapping, a user whose email is hidden and not in the account
email file) stop the run before any testing, naming the values to map.

The client is GET-only, like the GitHub adapter. Credentials come from the
JIRA_EMAIL and JIRA_API_TOKEN environment variables, never from configuration.
"""

from __future__ import annotations

import base64
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from urllib.parse import urlsplit

import httpx

from itgc.adapters.aws_iam import _dt
from itgc.adapters.capabilities import ChangeTicket
from itgc.adapters.csv_reports import CsvReport, _Row
from itgc.config import AuditPeriod, JiraChangeTickets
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


def jql_for(cfg: JiraChangeTickets, created_from: str, created_to_exclusive: str) -> str:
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


def _adf_text(node: dict[str, Any]) -> str:
    if node.get("type") == "text":
        return str(node.get("text", ""))
    if node.get("type") == "hardBreak":
        return "\n"
    # Blocks (children of the document, list items...) on separate lines; inline text joined.
    kids = node.get("content", []) or []
    blocks = any(c.get("type") != "text" and c.get("type") != "hardBreak" for c in kids)
    return ("\n" if blocks else "").join(_adf_text(c) for c in kids).strip()


@dataclass
class JiraChangeTicketSource:
    transport: JiraTransport
    store: EvidenceStore
    site_url: str
    cfg: JiraChangeTickets
    period: AuditPeriod
    account_emails: CsvReport | None = None
    _cache: dict[str, Sourced[list[ChangeTicket]]] = field(default_factory=dict)

    # ------------------------------------------------------------------ public
    def tickets(self) -> Sourced[list[ChangeTicket]]:
        if "t" in self._cache:
            hit = self._cache["t"]
            self.store.tag_active(hit.evidence)
            return hit
        started = datetime.now(UTC)
        frm = self.period.start - timedelta(days=self.cfg.created_lookback_days)
        to = self.period.end + timedelta(days=self.cfg.created_lookahead_days)
        jql = jql_for(self.cfg, frm.isoformat(), (to + timedelta(days=1)).isoformat())
        caller = self._caller()
        pages, urls = self._search(jql)
        issues = [i for page in pages for i in page.get("issues", [])]
        changelogs = ({i["key"]: self._changelog(i["key"]) for i in issues}
                      if self.cfg.approval.method == "transition" else {})
        completed = datetime.now(UTC)
        raw = json_bytes({"search_pages": pages, "changelogs": changelogs})
        host = urlsplit(self.site_url).hostname or self.site_url
        ev = self.store.capture(
            relpath="jira/change_tickets.json", raw=raw,
            source_system=f"Jira Cloud ({host}), project(s) {', '.join(self.cfg.projects)}",
            adapter="jira",
            call=f"GET {SEARCH} ({len(pages)} page(s)): " + " ; ".join(urls)
                 + (f" ; GET /rest/api/3/issue/<key>/changelog for {len(changelogs)} issue(s)"
                    if changelogs else ""),
            parameters={"jql": jql, "projects": list(self.cfg.projects),
                        "created_from": frm.isoformat(), "created_to": to.isoformat(),
                        "statuses": "all", "fields": self._fields(),
                        "approval_method": self.cfg.approval.method,
                        "approval_statuses": list(self.cfg.approval.statuses),
                        "timezone": "JQL dates use the API user's Jira time zone"},
            started_at=started, completed_at=completed, record_count=len(issues),
            source_as_of=completed, caller_identity=caller,
            notes=("Created-date window widened by "
                   f"{self.cfg.created_lookback_days} day(s) before and "
                   f"{self.cfg.created_lookahead_days} after the audit period."))
        self.store.tag_active(ev)
        emails = self._account_emails()
        tickets = self._parse(issues, changelogs, emails)
        out: Sourced[list[ChangeTicket]] = Sourced(tickets, ev)
        self._cache["t"] = out
        return out

    # ---------------------------------------------------------------- extract
    def _fields(self) -> list[str]:
        f, a = self.cfg.fields, self.cfg.approval
        wanted = ["summary", "status", "created", "reporter", f.change_type, f.repository,
                  f.emergency_reason, f.configuration_item, a.approver_field,
                  a.approved_at_field]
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
               emails: dict[str, str]) -> list[ChangeTicket]:
        problems: dict[str, set[str]] = {"status": set(), "change type": set(), "user": set()}

        def email(user: Any, what: str, key: str) -> str | None:
            if not user:
                return None
            if user.get("emailAddress"):
                return str(user["emailAddress"]).lower()
            acct = str(user.get("accountId", ""))
            if acct in emails:
                return emails[acct]
            problems["user"].add(f"{user.get('displayName', '?')} (account {acct}; {what} "
                                 f"on {key})")
            return None

        out: list[ChangeTicket] = []
        f, a = self.cfg.fields, self.cfg.approval
        for i in issues:
            key, fl = i["key"], i.get("fields", {})
            status_name = _text(fl.get("status")) or ""
            status = self.cfg.statuses.get(status_name)
            if status is None:
                problems["status"].add(status_name or "(blank)")
            ctype_raw = _text(fl.get(f.change_type)) or ""
            ctype = self.cfg.change_types.get(ctype_raw)
            if ctype is None:
                problems["change type"].add(ctype_raw or "(blank)")
            requested_by = email(fl.get("reporter"), "reporter", key)
            if a.method == "transition":
                author, approved_at = self._approval_from_history(changelogs.get(key, []))
                approver = email(author, "approver", key)
            else:
                assert a.approver_field and a.approved_at_field
                approver = email(fl.get(a.approver_field), "approver", key)
                approved_at = _dt(fl.get(a.approved_at_field))
            created = _dt(fl.get("created"))
            if status is None or ctype is None or requested_by is None or created is None:
                continue
            out.append(ChangeTicket(
                ticket_id=key, summary=_text(fl.get("summary")) or "", change_type=ctype,
                repository=_text(fl.get(f.repository)) if f.repository else None,
                requested_by_email=requested_by, created_at=created,
                approved_by_email=approver, approved_at=approved_at, status=status,
                emergency_reason=_text(fl.get(f.emergency_reason)) if f.emergency_reason
                else None,
                configuration_item=_text(fl.get(f.configuration_item))
                if f.configuration_item else None))
        msgs = []
        if problems["status"]:
            msgs.append("statuses not mapped under jira.change_tickets.statuses: "
                        + ", ".join(sorted(problems["status"])))
        if problems["change type"]:
            msgs.append(f"change types (field {f.change_type}) not mapped under "
                        "jira.change_tickets.change_types: "
                        + ", ".join(sorted(problems["change type"])))
        if problems["user"]:
            msgs.append("users whose email Jira does not show; add them to "
                        "jira.change_tickets.account_emails: "
                        + "; ".join(sorted(problems["user"])))
        if msgs:
            raise JiraDataError("Jira change tickets cannot be interpreted, so the controls "
                                "were not tested: " + " | ".join(msgs))
        return sorted(out, key=lambda t: t.ticket_id)

    def _approval_from_history(self, pages: list[dict[str, Any]]
                               ) -> tuple[dict[str, Any] | None, datetime | None]:
        """The author and time of the first move into an approval status."""
        wanted = {s.lower() for s in self.cfg.approval.statuses}
        entries = sorted((h for p in pages for h in p.get("values", [])),
                         key=lambda h: _dt(h.get("created")) or datetime.max.replace(tzinfo=UTC))
        for h in entries:
            for item in h.get("items", []):
                if item.get("field") == "status" and str(
                        item.get("toString", "")).lower() in wanted:
                    return h.get("author") or {}, _dt(h.get("created"))
        return None, None
