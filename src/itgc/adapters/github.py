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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

import httpx
import yaml

from itgc.adapters.aws_iam import RawResponse, _dt
from itgc.adapters.capabilities import OrgMember
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import Sourced

API = "https://api.github.com"
API_VERSION = "2022-11-28"


class ReadOnlyViolation(RuntimeError):
    pass


class GitHubTransport(Protocol):
    mode: str

    def token_owner(self) -> str: ...
    def get_paginated(self, path: str, params: dict[str, Any]) -> RawResponse: ...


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

    def request(self, method: str, url: str, **kw: Any) -> httpx.Response:
        if method.upper() != "GET":
            raise ReadOnlyViolation(f"blocked non-GET GitHub request: {method} {url}")
        resp = self._client.request("GET", url, **kw)
        resp.raise_for_status()
        return resp

    def get(self, url: str, **kw: Any) -> httpx.Response:
        return self.request("GET", url, **kw)


class LiveGitHubTransport:
    mode = "live"

    def __init__(self, token: str | None = None, base_url: str = API) -> None:
        token = token or os.environ.get("GITHUB_TOKEN")
        if not token:
            raise RuntimeError("GITHUB_TOKEN is not set (a read-only token is sufficient)")
        self.client = ReadOnlyClient(token, base_url)

    def token_owner(self) -> str:
        return str(self.client.get("/user").json()["login"])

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


def fixture_name(path: str, params: dict[str, Any]) -> str:
    """/orgs/<org>/members {role: admin} -> orgs_members_role_admin.json"""
    parts = path.strip("/").split("/")
    stem = "_".join([parts[0], *parts[2:]])
    for k, v in sorted(params.items()):
        if (k, v) != ("role", "all"):
            stem += f"_{k}_{v}"
    return f"{stem}.json"


class FixtureGitHubTransport:
    mode = "demo"

    def __init__(self, fixture_dir: Path) -> None:
        self._dir = fixture_dir
        meta = yaml.safe_load((fixture_dir / "fixture.yaml").read_text(encoding="utf-8"))
        self._owner: str = meta["token_owner"]
        self._captured_at = _dt(meta["captured_at"])

    def token_owner(self) -> str:
        return self._owner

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
