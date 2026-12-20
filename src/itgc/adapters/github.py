"""GitHub adapter (implements CodeHost).

The live transport is a GET-only httpx client: any other method raises before a
request is built. The token is read from the GITHUB_TOKEN environment variable,
never from configuration. Raw responses are saved page by page as a JSON list,
exactly as returned, before parsing.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol

import httpx
import yaml

from itgc.adapters.aws_iam import RawResponse, _dt
from itgc.adapters.capabilities import (
    AuditEvent,
    AuditLog,
    BranchSettings,
    CheckRun,
    Commit,
    OrgMember,
    OrgSettings,
    PullDetail,
    PullRequest,
    Release,
    Repository,
    Review,
)
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import Sourced

API = "https://api.github.com"
API_VERSION = "2022-11-28"
AUDIT_LOG_RETENTION_DAYS = 180
"""GitHub retains organization audit log events (web) for 180 days."""


class ReadOnlyViolation(RuntimeError):
    pass


class GitHubTransport(Protocol):
    mode: str

    def token_owner(self) -> str: ...
    def audit_log_history_start(self) -> datetime: ...
    def get_paginated(self, path: str, params: dict[str, Any]) -> RawResponse: ...
    def get_status(self, path: str, allow_status: tuple[int, ...] = (403, 404)
                   ) -> RawResponse: ...


class ReadOnlyClient:
    """Thin wrapper: exposes GET only."""

    def __init__(self, token: str, base_url: str = API) -> None:
        self._client = httpx.Client(
            base_url=base_url,
            headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                     "X-GitHub-Api-Version": API_VERSION,
                     "User-Agent": "itgc-evidence-as-code"},
            timeout=30.0,
        )

    def request(self, method: str, url: str, allow_status: tuple[int, ...] = (),
                **kw: Any) -> httpx.Response:
        if method.upper() != "GET":
            raise ReadOnlyViolation(f"blocked non-GET GitHub request: {method} {url}")
        resp = self._client.request("GET", url, **kw)
        if resp.status_code not in allow_status:
            resp.raise_for_status()
        return resp

    def get(self, url: str, allow_status: tuple[int, ...] = (), **kw: Any) -> httpx.Response:
        return self.request("GET", url, allow_status, **kw)


class LiveGitHubTransport:
    mode = "live"

    def __init__(self, token: str | None = None, base_url: str = API) -> None:
        token = token or os.environ.get("GITHUB_TOKEN")
        if not token:
            raise RuntimeError("GITHUB_TOKEN is not set (a read-only token is sufficient)")
        self.client = ReadOnlyClient(token, base_url)

    def token_owner(self) -> str:
        return str(self.client.get("/user").json()["login"])

    def audit_log_history_start(self) -> datetime:
        return datetime.now(UTC) - timedelta(days=AUDIT_LOG_RETENTION_DAYS)

    def get_status(self, path: str, allow_status: tuple[int, ...] = (403, 404)) -> RawResponse:
        """One GET whose 403/404 answer is evidence (e.g. "Branch not protected").
        Raw output: {"status": <HTTP status>, "body": <JSON body>}."""
        started = datetime.now(UTC)
        resp = self.client.get(path, allow_status)
        completed = datetime.now(UTC)
        return RawResponse(
            raw=json_bytes({"status": resp.status_code, "body": resp.json()}),
            call=f"GET {path} (HTTP {resp.status_code})", parameters={},
            started_at=started, completed_at=completed, source_as_of=completed)

    def get_paginated(self, path: str, params: dict[str, Any]) -> RawResponse:
        started = datetime.now(UTC)
        pages: list[Any] = []
        urls: list[str] = []
        url: str | None = path
        query: dict[str, Any] | None = {**params, "per_page": 100}
        while url:
            resp = self.client.get(url, params=query)
            urls.append(str(resp.request.url))
            pages.append(resp.json())
            nxt = resp.links.get("next")
            url = nxt["url"] if nxt else None
            query = None  # the next link already carries the query string
        completed = datetime.now(UTC)
        return RawResponse(
            raw=json_bytes(pages),
            call=f"GET {path} ({len(pages)} page(s)): " + " ; ".join(urls),
            parameters=params,
            started_at=started,
            completed_at=completed,
            source_as_of=completed,
        )


def _ts(value: Any) -> datetime:
    d = _dt(value)
    if d is None:
        raise ValueError(f"expected a timestamp, got {value!r}")
    return d


FIXTURE_PARAMS = {"role", "filter"}
"""Parameters that select a different result set and so a different fixture file.
Others (state, base, since, until, ...) are recorded in the evidence; the bundled
fixture is the response for the parameters a demo run uses."""


def fixture_name(path: str, params: dict[str, Any]) -> str:
    """/orgs/<org>/members {role: admin} -> orgs_members_role_admin.json
    /repos/<org>/<repo>/commits/<sha>/check-runs -> repos_<repo>_commits_<sha>_check-runs.json
    """
    parts = path.strip("/").split("/")
    stem = "_".join([parts[0], *parts[2:]])
    for k, v in sorted(params.items()):
        if k in FIXTURE_PARAMS and (k, v) != ("role", "all"):
            stem += f"_{k}_{v}"
    return f"{stem}.json"


class FixtureGitHubTransport:
    mode = "demo"

    def __init__(self, fixture_dir: Path) -> None:
        self._dir = fixture_dir
        meta = yaml.safe_load((fixture_dir / "fixture.yaml").read_text(encoding="utf-8"))
        self._owner: str = meta["token_owner"]
        self._captured_at = _dt(meta["captured_at"])
        self._audit_start = _dt(meta.get("audit_log_history_start"))
        self.audit_log_note: str = meta.get("audit_log_history_note", "")

    def token_owner(self) -> str:
        return self._owner

    def audit_log_history_start(self) -> datetime:
        if self._audit_start is None:
            raise RuntimeError("fixture.yaml has no audit_log_history_start")
        return self._audit_start

    def get_status(self, path: str, allow_status: tuple[int, ...] = (403, 404)) -> RawResponse:
        raw = (self._dir / fixture_name(path, {})).read_bytes()
        now = datetime.now(UTC)
        return RawResponse(raw=raw, call=f"GET {path} (HTTP {json.loads(raw)['status']})",
                           parameters={}, started_at=now, completed_at=now,
                           source_as_of=self._captured_at,
                           notes="DEMO: synthetic GitHub response bundled with the tool.")

    def get_paginated(self, path: str, params: dict[str, Any]) -> RawResponse:
        fname = fixture_name(path, params)
        raw = (self._dir / fname).read_bytes()
        now = datetime.now(UTC)
        return RawResponse(
            raw=raw,
            call=f"GET {path} ({len(json.loads(raw))} page(s))",
            parameters=params,
            started_at=now,
            completed_at=now,
            source_as_of=self._captured_at,
            notes="DEMO: synthetic GitHub response bundled with the tool.",
        )


@dataclass
class GitHubOrg:
    transport: GitHubTransport
    store: EvidenceStore
    org_name: str
    _cache: dict[str, Sourced[Any]] = field(default_factory=dict)

    @property
    def org(self) -> str:
        return self.org_name

    def org_members(self) -> Sourced[list[OrgMember]]:
        return self._members({"role": "all"})

    def org_owners(self) -> Sourced[list[OrgMember]]:
        return self._members({"role": "admin"})

    def members_without_2fa(self) -> Sourced[list[OrgMember]]:
        """Requires an organization owner token; GitHub returns 2FA status only to owners."""
        return self._members({"filter": "2fa_disabled"})

    def org_settings(self) -> Sourced[OrgSettings]:
        """GET /orgs/{org}. Security fields are returned only to organization owners."""
        path = f"/orgs/{self.org_name}"
        key = fixture_name(path, {})
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        resp = self.transport.get_paginated(path, {})
        o = json.loads(resp.raw)[0]
        value = OrgSettings(
            login=o.get("login", self.org_name),
            two_factor_required=o.get("two_factor_requirement_enabled"),
            default_repository_permission=o.get("default_repository_permission"),
            members_can_create_repositories=o.get("members_can_create_repositories"))
        ev = self._capture(f"github/{key}", resp.raw, resp.call, resp.parameters,
                           resp.started_at, resp.completed_at, resp.source_as_of, 1, resp.notes)
        sourced: Sourced[OrgSettings] = Sourced(value, ev)
        self._cache[key] = sourced
        return sourced

    def _members(self, params: dict[str, Any]) -> Sourced[list[OrgMember]]:
        path = f"/orgs/{self.org_name}/members"
        key = fixture_name(path, params)
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        resp = self.transport.get_paginated(path, params)
        members = [
            OrgMember(login=m["login"], user_id=int(m["id"]), account_type=m.get("type", "User"))
            for page in json.loads(resp.raw) for m in page
        ]
        ev = self.store.capture(
            relpath=f"github/{key}",
            raw=resp.raw,
            source_system=f"GitHub organization {self.org_name}",
            adapter="github",
            call=resp.call,
            parameters=resp.parameters,
            started_at=resp.started_at,
            completed_at=resp.completed_at,
            record_count=len(members),
            source_as_of=resp.source_as_of,
            caller_identity=self.transport.token_owner(),
            notes=resp.notes,
        )
        self.store.tag_active(ev)
        sourced: Sourced[list[OrgMember]] = Sourced(members, ev)
        self._cache[key] = sourced
        return sourced

    # ------------------------------------------------------------ change data
    def _capture(self, relpath: str, raw: bytes, call: str, params: dict[str, Any],
                 started: datetime, completed: datetime, as_of: datetime | None, count: int,
                 notes: str) -> Any:
        ev = self.store.capture(
            relpath=relpath, raw=raw, source_system=f"GitHub organization {self.org_name}",
            adapter="github", call=call, parameters=params, started_at=started,
            completed_at=completed, record_count=count, source_as_of=as_of,
            caller_identity=self.transport.token_owner(), notes=notes)
        self.store.tag_active(ev)
        return ev

    def _list(self, path: str, params: dict[str, Any], parse: Any) -> Sourced[Any]:
        key = fixture_name(path, params)
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        resp = self.transport.get_paginated(path, params)
        items = [parse(x) for page in json.loads(resp.raw) for x in page]
        ev = self._capture(f"github/{key}", resp.raw, resp.call, resp.parameters,
                           resp.started_at, resp.completed_at, resp.source_as_of, len(items),
                           resp.notes)
        sourced: Sourced[Any] = Sourced(items, ev)
        self._cache[key] = sourced
        return sourced

    def repositories(self) -> Sourced[list[Repository]]:
        return self._list(f"/orgs/{self.org_name}/repos", {"type": "all"}, lambda r: Repository(
            name=r["name"], archived=bool(r.get("archived")),
            default_branch=r.get("default_branch", "main"), topics=tuple(r.get("topics", []))))

    def releases(self, repo: str) -> Sourced[list[Release]]:
        return self._list(f"/repos/{self.org_name}/{repo}/releases", {}, lambda r: Release(
            repo=repo, tag=r["tag_name"], name=r.get("name") or r["tag_name"],
            published_at=_ts(r["published_at"]) if r.get("published_at") else None,
            draft=bool(r.get("draft")), prerelease=bool(r.get("prerelease")),
            author=(r.get("author") or {}).get("login", "")))

    def closed_pulls(self, repo: str, base: str) -> Sourced[list[PullRequest]]:
        def parse(p: dict[str, Any]) -> PullRequest:
            return PullRequest(
                repo=repo, number=int(p["number"]), title=p["title"], body=p.get("body") or "",
                author=p["user"]["login"], head_ref=p["head"]["ref"], head_sha=p["head"]["sha"],
                base_ref=p["base"]["ref"], created_at=_ts(p["created_at"]),
                merged_at=_ts(p["merged_at"]) if p.get("merged_at") else None,
                merge_commit_sha=p.get("merge_commit_sha"))
        return self._list(f"/repos/{self.org_name}/{repo}/pulls",
                          {"state": "closed", "base": base}, parse)

    def branch_commits(self, repo: str, branch: str, since: datetime,
                       until: datetime) -> Sourced[list[Commit]]:
        def parse(c: dict[str, Any]) -> Commit:
            return Commit(
                repo=repo, sha=c["sha"], message=c["commit"]["message"],
                author_login=(c.get("author") or {}).get("login"),
                committer_login=(c.get("committer") or {}).get("login"),
                committed_at=_ts(c["commit"]["committer"]["date"]),
                parent_count=len(c.get("parents", [])))
        return self._list(f"/repos/{self.org_name}/{repo}/commits", {
            "sha": branch, "since": since.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "until": until.strftime("%Y-%m-%dT%H:%M:%SZ")}, parse)

    def _bundle(self, relpath: str, items: list[str], path_of: Any, call: str,
                parse: Any) -> Sourced[Any]:
        """One API call per item, captured as a single evidence file {item: pages}."""
        if relpath in self._cache:
            hit = self._cache[relpath]
            self.store.tag_active(hit.evidence)
            return hit
        bundle: dict[str, Any] = {}
        started = completed = datetime.now(UTC)
        as_of: datetime | None = None
        notes = ""
        for i, item in enumerate(items):
            resp = self.transport.get_paginated(path_of(item), {})
            bundle[item] = json.loads(resp.raw)
            started = resp.started_at if i == 0 else min(started, resp.started_at)
            completed = max(completed, resp.completed_at)
            as_of, notes = resp.source_as_of, resp.notes
        parsed = {item: parse(pages) for item, pages in bundle.items()}
        count = sum(len(v) if isinstance(v, list) else 1 for v in parsed.values())
        ev = self._capture(relpath, json_bytes(bundle), call.format(n=len(bundle)),
                           {"requests": len(bundle)}, started, completed, as_of, count, notes)
        sourced: Sourced[Any] = Sourced(parsed, ev)
        self._cache[relpath] = sourced
        return sourced

    def _per_commit(self, repo: str, shas: list[str], suffix: str, label: str,
                    parse: Any) -> Sourced[Any]:
        base = f"/repos/{self.org_name}/{repo}/commits"
        return self._bundle(
            f"github/repos_{repo}_commits_{suffix}.json", sorted(set(shas)),
            lambda sha: f"{base}/{sha}/{suffix}",
            f"GET {base}/{{{{sha}}}}/{suffix} for {{n}} commit(s); responses keyed by sha "
            f"({label})", parse)

    def _per_pull(self, repo: str, numbers: list[int], suffix: str, label: str,
                  parse: Any) -> Sourced[Any]:
        base = f"/repos/{self.org_name}/{repo}/pulls"
        tail = f"/{suffix}" if suffix else ""
        res = self._bundle(
            f"github/repos_{repo}_pulls_{suffix or 'detail'}.json",
            [str(n) for n in sorted(set(numbers))], lambda n: f"{base}/{n}{tail}",
            f"GET {base}/{{{{number}}}}{tail} for {{n}} pull request(s); responses keyed by "
            f"number ({label})", parse)
        return Sourced({int(k): v for k, v in res.value.items()}, res.evidence)

    def pull_details(self, repo: str, numbers: list[int]) -> Sourced[dict[int, PullDetail]]:
        def parse(pages: list[dict[str, Any]]) -> PullDetail:
            p = pages[0]
            return PullDetail(
                number=int(p["number"]), author=p["user"]["login"], head_sha=p["head"]["sha"],
                merged_at=_ts(p["merged_at"]) if p.get("merged_at") else None,
                merge_commit_sha=p.get("merge_commit_sha"),
                merged_by=(p.get("merged_by") or {}).get("login"))
        return self._per_pull(repo, numbers, "", "pull request detail, incl. merged_by", parse)

    def pull_reviews(self, repo: str, numbers: list[int]) -> Sourced[dict[int, list[Review]]]:
        def parse(pages: list[list[dict[str, Any]]]) -> list[Review]:
            return [Review(reviewer=(r.get("user") or {}).get("login", "(ghost)"),
                           state=r["state"],
                           submitted_at=_ts(r["submitted_at"]) if r.get("submitted_at")
                           else None, commit_id=r.get("commit_id", ""))
                    for page in pages for r in page]
        return self._per_pull(repo, numbers, "reviews", "reviews", parse)

    def pull_commits(self, repo: str, numbers: list[int]) -> Sourced[dict[int, list[Commit]]]:
        def parse(pages: list[list[dict[str, Any]]]) -> list[Commit]:
            return [Commit(repo=repo, sha=c["sha"], message=c["commit"]["message"],
                           author_login=(c.get("author") or {}).get("login"),
                           committer_login=(c.get("committer") or {}).get("login"),
                           committed_at=_ts(c["commit"]["author"]["date"]),
                           parent_count=len(c.get("parents", [])))
                    for page in pages for c in page]
        return self._per_pull(repo, numbers, "commits", "commits in the pull request", parse)

    def check_runs(self, repo: str, shas: list[str]) -> Sourced[dict[str, list[CheckRun]]]:
        def parse(pages: list[dict[str, Any]]) -> list[CheckRun]:
            return [CheckRun(name=r["name"], status=r["status"], conclusion=r.get("conclusion"),
                             completed_at=_dt(r["completed_at"]) if r.get("completed_at")
                             else None, app=(r.get("app") or {}).get("slug", ""))
                    for page in pages for r in page.get("check_runs", [])]
        return self._per_commit(repo, shas, "check-runs", "CI check runs", parse)

    def commit_pulls(self, repo: str, shas: list[str]) -> Sourced[dict[str, list[int]]]:
        def parse(pages: list[list[dict[str, Any]]]) -> list[int]:
            return [int(p["number"]) for page in pages for p in page]
        return self._per_commit(repo, shas, "pulls", "pull requests associated with commit",
                                parse)

    def org_audit_log(self, start: datetime, end: datetime) -> Sourced[AuditLog]:
        """Organization audit log (web events) for the window, oldest first.

        GET /orgs/{org}/audit-log needs GitHub Enterprise Cloud and an owner token with
        read:audit_log. Each event's affected user is recorded as a GitHub::User resource.
        """
        path = f"/orgs/{self.org_name}/audit-log"
        params = {"phrase": f"created:{start:%Y-%m-%d}..{end:%Y-%m-%d}", "include": "web",
                  "order": "asc"}
        key = fixture_name(path, params)
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        resp = self.transport.get_paginated(path, params)
        events = []
        for page in json.loads(resp.raw):
            for e in page:
                when = datetime.fromtimestamp(int(e["@timestamp"]) / 1000, tz=UTC)
                if not (start <= when <= end):
                    continue
                res = tuple(("GitHub::User", str(e[k])) for k in ("user",) if e.get(k))
                if e.get("repo"):
                    res += (("GitHub::Repository", str(e["repo"]).rsplit("/", 1)[-1]),)
                if e.get("branch"):
                    res += (("GitHub::Branch", str(e["branch"])),)
                events.append(AuditEvent(
                    event_id=str(e.get("_document_id", "")), event_time=when,
                    event_name=str(e["action"]), event_source="github.com",
                    actor=str(e.get("actor", "")), read_only=False, resources=res))
        events.sort(key=lambda ev: ev.event_time)
        log = AuditLog(query=params["phrase"], events=events, query_start=start, query_end=end,
                       coverage_start=self.transport.audit_log_history_start())
        ev = self._capture(f"github/{key}", resp.raw, resp.call, resp.parameters,
                           resp.started_at, resp.completed_at, resp.source_as_of, len(events),
                           resp.notes)
        sourced: Sourced[AuditLog] = Sourced(log, ev)
        self._cache[key] = sourced
        return sourced

    def branch_settings(self, repo: str, branch: str) -> Sourced[BranchSettings]:
        """Classic branch protection, effective branch rules and repository rulesets for
        one branch, captured as one evidence file keyed by request path."""
        key = f"branch:{repo}:{branch}"
        if key in self._cache:
            hit = self._cache[key]
            self.store.tag_active(hit.evidence)
            return hit
        base = f"/repos/{self.org_name}/{repo}"
        calls = [f"{base}/branches/{branch}/protection", f"{base}/rules/branches/{branch}",
                 f"{base}/rulesets"]
        bundle: dict[str, Any] = {}
        first: RawResponse | None = None
        for path in calls:
            r = self.transport.get_status(path)
            first = first or r
            bundle[path] = json.loads(r.raw)
        listed = bundle[calls[2]]["body"] if bundle[calls[2]]["status"] == 200 else []
        for rs in listed:
            path = f"{base}/rulesets/{rs['id']}"
            bundle[path] = json.loads(self.transport.get_status(path).raw)
        assert first is not None
        classic, rules, rulesets = (bundle[c] for c in calls)
        value = BranchSettings(
            repo=repo, branch=branch,
            classic_status=int(classic["status"]),
            classic=classic["body"] if classic["status"] == 200 else None,
            rules_status=int(rules["status"]),
            effective_rules=list(rules["body"]) if rules["status"] == 200 else [],
            rulesets_status=int(rulesets["status"]),
            rulesets=[bundle[f"{base}/rulesets/{rs['id']}"]["body"] for rs in listed])
        ev = self._capture(
            f"github/repos_{repo}_branch_{branch}_protection.json", json_bytes(bundle),
            f"GET {len(bundle)} branch protection and ruleset endpoints for {repo}:{branch}; "
            "responses keyed by path, with HTTP status", {"branch": branch},
            first.started_at, datetime.now(UTC), first.source_as_of,
            len(value.effective_rules) + len(value.rulesets) + (1 if value.classic else 0),
            first.notes)
        sourced: Sourced[BranchSettings] = Sourced(value, ev)
        self._cache[key] = sourced
        return sourced
