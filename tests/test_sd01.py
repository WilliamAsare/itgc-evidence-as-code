"""SD-01 unit tests: versions, population, attributes, IPE, register CSV, GitHub releases."""

from __future__ import annotations

from dataclasses import replace
from datetime import UTC, date, datetime
from pathlib import Path
from typing import Any

import pytest

from itgc.adapters.aws_iam import RawResponse
from itgc.adapters.capabilities import Employee, Release, ReleaseRecord
from itgc.adapters.csv_reports import ReleaseRow, parse_rows
from itgc.adapters.github import GitHubOrg
from itgc.config import AuditPeriod, ReleasePolicy, RunConfig
from itgc.controls.sd01_system_implementation.control import (
    SD01Populations,
    SD01SystemImplementation,
    is_major,
    version,
)
from itgc.engine.calendar import BusinessCalendar
from itgc.engine.context import RunContext
from itgc.engine.models import AttributeResult, Result, RunOptions
from itgc.ipe.evidence_store import EvidenceStore, json_bytes
from itgc.ipe.models import IPECheckResult, IPEResult, Sourced
from tests.conftest import fake_evidence, sourced

PERIOD = AuditPeriod.model_validate({"start": "2026-01-01", "end": "2026-06-30",
                                     "label": "H1"})
POLICY = ReleasePolicy.model_validate({"go_live_approvers": ["cfo@x"]})
GO_LIVE = date(2026, 3, 16)


def rel(tag: str, day: date = GO_LIVE, repo: str = "ledger", **kw: Any) -> Release:
    return Release(repo, tag, tag, datetime(day.year, day.month, day.day, 13, tzinfo=UTC),
                   kw.get("draft", False), kw.get("prerelease", False), "dev")


def rec(rid: str = "REL-1", ver: str | None = "2.0.0", *, kind: str = "Major release",
        status: str = "Live", go_live: date = GO_LIVE, repo: str | None = "ledger",
        uat: str | None = "ctl@x", uat_at: date | None = date(2026, 3, 10),
        approver: str | None = "cfo@x", approved: date | None = date(2026, 3, 12),
        conversion: bool = False, validator: str | None = None,
        validated: date | None = None) -> ReleaseRecord:
    return ReleaseRecord(rid, repo or "Billing", repo, ver, kind, status, go_live, uat, uat_at,
                         approver, approved, conversion, validator, validated,
                         "MIG-1" if conversion else None)


ROSTER = [Employee("E1", "Controller", "ctl@x", "Finance", "Controller", None,
                   date(2020, 1, 1), None, "Active"),
          Employee("E2", "Engineer", "dev@x", "Engineering", "Engineer", None,
                   date(2020, 1, 1), None, "Active"),
          Employee("E3", "CFO", "cfo@x", "Finance", "CFO", None, date(2020, 1, 1), None,
                   "Active")]


def build(register: list[ReleaseRecord] | None = None,
          releases: list[Release] | None = None,
          params: dict[str, str] | None = None) -> SD01Populations:
    return SD01Populations(
        register=Sourced(register if register is not None else [rec()],
                         replace(fake_evidence("E-1"), parameters=params if params is not None
                                 else {"go_live_from": "2025-01-01",
                                       "go_live_to": "2026-07-31"})),
        releases={"ledger": sourced(releases if releases is not None else [rel("v2.0.0")],
                                    "E-2")},
        roster=sourced(ROSTER, "E-3"), period=PERIOD, policy=POLICY)


@pytest.fixture
def ctx(demo_cfg: RunConfig, tmp_path: Path) -> RunContext:
    return RunContext("t", "demo", demo_cfg, RunOptions(), EvidenceStore(tmp_path, "demo"),
                      BusinessCalendar(demo_cfg.holidays), datetime(2026, 7, 1, tzinfo=UTC))


def results(p: SD01Populations, ctx: RunContext, key: str = "REL-1"
            ) -> dict[str, AttributeResult]:
    ctl = SD01SystemImplementation()
    occ = next(o for o in ctl.occurrences(p, ctx) if o.key == key)
    return {r.attribute_id: r for r in ctl.test(occ, p, ctx, ["A", "B", "C"])}


def ipe(p: SD01Populations, ctx: RunContext) -> dict[str, IPECheckResult]:
    return {r.check_id: r for r in SD01SystemImplementation().ipe_checks(p, ctx)}


# ------------------------------------------------------------------- population


def test_versions() -> None:
    assert version("v3.1.0") == (3, 1, 0) and version("3.0.0") == (3, 0, 0)
    assert version("v3.0.0-rc.1") is None and version("release-7") is None
    assert is_major("v4.0.0") and not is_major("v4.1.0") and not is_major("v0.0.0")


def test_population() -> None:
    p = build([rec(), rec("REL-2", "2.1.0", kind="Minor release"),
               rec("REL-3", None, kind="New system", repo=None),
               rec("REL-4", "3.0.0", status="Cancelled"),
               rec("REL-5", "1.0.0", go_live=date(2025, 12, 1))],
              [rel("v2.0.0"), rel("v2.1.0"), rel("v4.0.0", date(2026, 5, 4)),
               rel("v5.0.0", prerelease=True), rel("v6.0.0", draft=True)])
    assert sorted(p.items) == ["REL-1", "REL-3", "ledger v4.0.0"]


def test_minor_in_register_but_major_on_github(ctx: RunContext) -> None:
    p = build([rec(kind="Minor release")])
    assert "Recorded as minor release" in p.items["REL-1"].note
    c = ipe(p, ctx)["IPE-SD01-02"]
    assert c.result is IPEResult.PASS and [x.key for x in c.explained] == ["REL-1"]


def test_cancelled_in_register_but_released(ctx: RunContext) -> None:
    p = build([rec(status="Cancelled")])
    assert "says cancelled" in p.items["ledger v2.0.0"].note


# ------------------------------------------------------------------ attributes


def test_compliant(ctx: RunContext) -> None:
    r = results(build(), ctx)
    assert [r[a].result for a in "ABC"] == [Result.PASS, Result.PASS, Result.NA]


@pytest.mark.parametrize(("record", "attr", "text"), [
    (rec(uat=None, uat_at=None), "A", "No UAT sign-off"),
    (rec(uat="dev@x"), "A", "Engineering), not a business user"),
    (rec(uat="temp@x"), "A", "Signer temp@x is not in the HR roster"),
    (rec(uat_at=date(2026, 3, 17)), "A", "after go-live"),
    (rec(approver=None, approved=None), "B", "No go-live approval"),
    (rec(approved=date(2026, 3, 18)), "B", "after go-live"),
    (rec(approver="ctl@x"), "B", "not an authorized go-live approver"),
    (rec(conversion=True), "C", "no validation recorded"),
    (rec(conversion=True, validator="ctl@x", validated=date(2026, 3, 19)), "C",
     "after go-live"),
])
def test_exceptions(ctx: RunContext, record: ReleaseRecord, attr: str, text: str) -> None:
    r = results(build([record]), ctx)[attr]
    assert r.result is Result.EXCEPTION and text in r.comment


def test_conversion_validated(ctx: RunContext) -> None:
    r = results(build([rec(conversion=True, validator="ctl@x",
                           validated=date(2026, 3, 13))]), ctx)["C"]
    assert r.result is Result.PASS and "MIG-1" in r.comment


def test_github_release_without_register_entry(ctx: RunContext) -> None:
    r = results(build([]), ctx, "ledger v2.0.0")
    assert all(r[a].result is Result.EXCEPTION for a in "ABC")
    assert "no register entry" in r["A"].comment


# ------------------------------------------------------------------------- IPE


def test_ipe_clean(ctx: RunContext) -> None:
    assert all(r.result is IPEResult.PASS for r in ipe(build(), ctx).values())


def test_ipe_register_integrity(ctx: RunContext) -> None:
    p = build([rec(), rec(uat_at=None), rec("REL-2", approved=None)], params={})
    sides = {(x.key, x.side) for x in ipe(p, ctx)["IPE-SD01-01"].unexplained}
    assert sides == {("Register parameters", "Window not documented"),
                     ("REL-1", "Duplicate ID"), ("REL-1", "UAT sign-off incomplete"),
                     ("REL-2", "Go-live approval incomplete")}


def test_ipe_register_release_not_on_github(ctx: RunContext) -> None:
    c = ipe(build(releases=[]), ctx)["IPE-SD01-02"]
    assert [(x.key, x.side) for x in c.unexplained] == [
        ("REL-1", "Register release not on GitHub")]


def test_ipe_dates(ctx: RunContext) -> None:
    c = ipe(build(releases=[rel("v2.0.0", date(2026, 3, 2))]), ctx)["IPE-SD01-03"]
    assert [x.key for x in c.unexplained] == ["REL-1"] and "14 days" in c.unexplained[0].detail


def test_ipe_people(ctx: RunContext) -> None:
    c = ipe(build([rec(uat="temp@x")]), ctx)["IPE-SD01-04"]
    assert [x.key for x in c.unexplained] == ["temp@x"]


# --------------------------------------------------------------------- adapters


def test_register_rows() -> None:
    hdr = ("release_id,system,repository,version,release_type,status,go_live_date,"
           "uat_signed_off_by_email,uat_signed_off_at,go_live_approved_by_email,"
           "go_live_approved_at,data_conversion,conversion_validated_by_email,"
           "conversion_validated_at,conversion_ref\n")
    (row,) = parse_rows((hdr + "REL-1,Billing,,,New system,Live,2026-02-02,a@x,2026-01-27,"
                         "b@x,2026-01-29,Yes,c@x,2026-01-31,MIG-1\n").encode(),
                        ReleaseRow, "r.csv")
    assert row.repository is None and row.data_conversion == "Yes"


class StubGitHub:
    mode = "live"

    def __init__(self) -> None:
        self.paths: list[str] = []

    def token_owner(self) -> str:
        return "auditor"

    def get_paginated(self, path: str, params: dict[str, Any]) -> RawResponse:
        self.paths.append(path)
        body = [[{"tag_name": "v2.0.0", "name": "Ledger 2", "draft": False, "prerelease": False,
                  "published_at": "2026-03-16T13:00:00Z", "author": {"login": "dev"}},
                 {"tag_name": "v2.1.0", "draft": True, "published_at": None}]]
        now = datetime.now(UTC)
        return RawResponse(json_bytes(body), f"GET {path}", params, now, now, now)


def test_github_releases(tmp_path: Path) -> None:
    gh = StubGitHub()
    org = GitHubOrg(gh, EvidenceStore(tmp_path, "live"), "acme")  # type: ignore[arg-type]
    published, draft = org.releases("ledger").value
    assert gh.paths == ["/repos/acme/ledger/releases"]
    assert (published.tag, published.author, published.published_at) == (
        "v2.0.0", "dev", datetime(2026, 3, 16, 13, tzinfo=UTC))
    assert draft.draft and draft.published_at is None and draft.name == "v2.1.0"
