"""Golden tests: the --demo run must produce exactly the planted findings.

If a change to the generator, the seed or a control alters these, update
docs/demo-data.md in the same change.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
from pathlib import Path

import openpyxl
import pytest
from typer.testing import CliRunner

from itgc.cli import app
from itgc.config import demo_data_dir
from itgc.engine import registry
from itgc.engine.models import Conclusion, Result
from itgc.engine.runner import ControlResult, RunResult
from itgc.ipe.models import IPEResult
from itgc.ipe.verify import verify_run
from itgc.workpaper.excel import TABS

ROOT = Path(__file__).resolve().parents[1]


def _ac01(run: RunResult):  # type: ignore[no-untyped-def]
    return next(c for c in run.controls if c.control_id == "AC-01")


def test_registry_discovers_controls_with_valid_definitions() -> None:
    controls = registry.discover()
    assert {"AC-01", "AC-02", "AC-03", "AC-04", "AC-05", "AC-06", "AC-07", "AC-08",
            "AC-09", "CM-01", "CM-02", "CM-03",
            "CM-04", "OP-01", "OP-02", "OP-03", "OP-04", "OP-05", "SD-01",
            "SD-02"} <= set(controls)
    for cls in controls.values():
        ids = [a.id for a in cls.definition.attributes]
        assert len(ids) == len(set(ids))
    d = controls["AC-01"].definition
    assert [a.id for a in d.attributes] == ["A", "B", "C"]
    assert len({c.id for c in d.ipe_checks}) == len(d.ipe_checks)


def test_demo_ipe_results(demo_run: RunResult) -> None:
    cr = _ac01(demo_run)
    exc = {r.check_id: sorted(d.key for d in r.unexplained) for r in cr.ipe_exceptions}
    assert exc == {"IPE-AC01-05/UAR-FY26-Q4": ["user:d.whitfield", "user:svc-recon-batch"]}
    by_id = {r.check_id: r for r in cr.ipe_results}
    assert by_id["IPE-AC01-01"].count_a == by_id["IPE-AC01-01"].count_b == 42
    assert all(r.result is IPEResult.PASS for k, r in by_id.items() if k not in exc)


def test_demo_sample_is_documented_seed_selection(demo_run: RunResult) -> None:
    cr = _ac01(demo_run)
    assert cr.sample is not None
    assert cr.sample.seed_material == "20261219:AC-01"
    assert [i.occurrence.key for i in cr.sample.items] == ["UAR-FY26-Q3", "UAR-FY26-Q4"]


def _findings(run: RunResult) -> set[tuple[str, str, str, bool]]:
    return {(d.attribute_id, d.occurrence_key, d.sub_item, d.in_sample)
            for d in _ac01(run).deviations}


SAMPLE_FINDINGS = {
    ("B", "UAR-FY26-Q3", "m.okafor", True),
    ("C", "UAR-FY26-Q3", "t.nguyen", True),
    ("C", "UAR-FY26-Q4", "t.nguyen", True),
}


def test_demo_findings_default(demo_run: RunResult) -> None:
    cr = _ac01(demo_run)
    assert _findings(demo_run) == SAMPLE_FINDINGS
    assert cr.conclusion is Conclusion.NOT_CONCLUDED_IPE
    assert not cr.full_population_performed


def test_demo_findings_full_population(demo_run_full: RunResult) -> None:
    assert _findings(demo_run_full) == SAMPLE_FINDINGS  # nothing further outside the sample
    assert _ac01(demo_run_full).conclusion is Conclusion.NOT_CONCLUDED_IPE


def test_demo_outputs_and_integrity(demo_run_full: RunResult) -> None:
    run = demo_run_full
    assert verify_run(run.run_dir).ok
    wp = openpyxl.load_workbook(run.outputs["AC-01"])
    assert wp.sheetnames == TABS
    summary = [c for row in wp["Summary"].iter_rows(values_only=True) for c in row if c]
    assert "Not concluded: IPE exception unresolved" in summary
    assert run.manifest_sha256 in summary
    assert any(isinstance(c, str) and c.startswith("- [IPE-AC01-05/UAR-FY26-Q4]")
               for c in summary)
    exc = [c for row in wp["Exceptions"].iter_rows(values_only=True) for c in row if c]
    assert "3. Attribute deviations identified outside the sample" in exc
    assert "AC-01.DEV-01" in exc
    cm01 = openpyxl.load_workbook(run.outputs["CM-01"])
    cells = [c for row in cm01["Exceptions"].iter_rows(values_only=True) for c in row if c]
    assert "CM-01.DEV-01" in cells and "CM-01.OOS-01" in cells
    rollup = openpyxl.load_workbook(run.outputs["ROLLUP"])
    assert rollup.sheetnames == ["Control Summary", "Deficiency Listing", "Framework Mappings"]
    md = run.outputs["SUMMARY"].read_text(encoding="utf-8")
    assert "IPE-AC01-05/UAR-FY26-Q4" in md and "Demo run" in md


def test_demo_summary_fits_on_a_page(demo_run_full: RunResult) -> None:
    """The project spec asks for a one-page Markdown summary per run. It had grown to 197 lines
    (every deviation in full, plus the framework table, which is in the roll-up)."""
    md = demo_run_full.outputs["SUMMARY"].read_text(encoding="utf-8")
    assert len(md.splitlines()) <= 70
    findings = [ln for ln in md.splitlines() if ln.startswith("- **")
                and " attribute deviation(s) " in ln]
    assert len(findings) == len({cr.control_id for cr in demo_run_full.controls
                                 if cr.deviations})
    ac02 = next(ln for ln in findings if ln.startswith("- **AC-02**"))
    assert ac02 == ("- **AC-02** In sample: 2 item(s) with exceptions, 3 attribute deviation(s) "
                    "(A x1, B x2): `E1011`, `E1028`.")
    assert "20 control workpaper(s)" in md
    cm02 = next(ln for ln in findings if ln.startswith("- **CM-02**"))
    assert cm02 == ("- **CM-02** In sample: 1 item(s) with exceptions, 1 attribute deviation(s) "
                    "(A x1): `ledger-api#421`. Outside sample: 1 item(s) with exceptions, 1 "
                    "attribute deviation(s) (B x1): `ledger-api#435`.")


CLEAN_CONTROLS = {"AC-06", "AC-09", "CM-03", "OP-01", "OP-04", "SD-02"}


@pytest.mark.parametrize("fixture", ["demo_run", "demo_run_full"])
def test_demo_conclusions(fixture: str, request: pytest.FixtureRequest) -> None:
    """Six controls conclude Effective, AC-01 is held by its IPE exception, the rest fail in
    the sample itself, so the picture is the same with and without --full-population."""
    run: RunResult = request.getfixturevalue(fixture)
    by_conclusion = {c: {cr.control_id for cr in run.controls if cr.conclusion is c}
                     for c in Conclusion}
    assert by_conclusion[Conclusion.EFFECTIVE] == CLEAN_CONTROLS
    assert by_conclusion[Conclusion.NOT_CONCLUDED_IPE] == {"AC-01"}
    assert len(by_conclusion[Conclusion.EXCEPTIONS]) == 13
    for cr in run.controls:
        assert bool(cr.sample_deviations) == (cr.control_id not in CLEAN_CONTROLS), cr.control_id


def test_demo_plants_one_or_two_items_per_failing_control(demo_run_full: RunResult) -> None:
    for cr in demo_run_full.controls:
        failed = {d.occurrence_key for d in cr.deviations}
        assert len(failed) == 0 if cr.control_id in CLEAN_CONTROLS else 1 <= len(failed) <= 2


def test_demo_full_population_adds_findings(demo_run_full: RunResult) -> None:
    assert {cr.control_id for cr in demo_run_full.controls if cr.outside_deviations} == {
        "AC-08", "CM-01", "CM-02", "OP-02", "OP-03"}


def _assert_every_attribute_passed(cr: ControlResult) -> None:
    """Effective because each attribute was tested and passed, not because nothing was tested."""
    assert cr.conclusion is Conclusion.EFFECTIVE and not cr.deviations
    for a in cr.definition.attributes:
        assert any(t.summary(a.id) is Result.PASS for t in cr.sample_tests), a.id


AC02_FINDINGS = {
    ("A", "IAM:t.nguyen"),      # terminated 2026-05-15, console + key still active
    ("B", "IAM:t.nguyen"),      # never removed
    ("B", "IAM:r.castillo"),    # removed 3 business days after termination
}


def test_demo_ac02(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-02")
    assert not cr.ipe_exceptions, [r.check_id for r in cr.ipe_exceptions]
    assert cr.sample is not None and len(cr.sample.items) == 9  # population <= 25: all tested
    assert cr.sample.seed_material is None
    assert {(d.attribute_id, d.sub_item) for d in cr.deviations} == AC02_FINDINGS
    assert cr.conclusion is Conclusion.EXCEPTIONS
    # o.adeyemi never had an account: every attribute N/A, not a pass.
    adeyemi = next(t for t in cr.sample_tests if "Adeyemi" in t.occurrence.label)
    assert {r.result.value for r in adeyemi.results} == {"N/A"}
    # b.holt: removed on time (Fri -> Mon); activity on the termination day is allowed.
    holt = next(t for t in cr.sample_tests if "Holt" in t.occurrence.label)
    assert {holt.summary(a).value for a in "ABC"} == {"Pass"}


AC03_FINDINGS = {
    ("A", "AWS user:r.dubois", ""),  # admin via inline policy, not on register
    ("B", "AWS role:OrganizationAccountAccessRole", ""),  # admin role assumable without MFA
}


def test_demo_ac03(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-03")
    assert not cr.ipe_exceptions
    assert cr.sample is not None and cr.sample.method.startswith("Not sampled")
    assert {o.key for o in cr.occurrences} == {
        "AWS user:l.fischer", "AWS user:m.okafor", "AWS user:o.reyes", "AWS user:p.osei",
        "AWS user:r.dubois", "AWS role:OrganizationAccountAccessRole",
        "AWS role:break-glass-admin", "AWS root", "GitHub owner:lfischer-kl",
        "GitHub owner:rkhan-kl", "GitHub owner:wchen-kl"}
    assert {(d.attribute_id, d.occurrence_key, d.sub_item) for d in cr.deviations} == AC03_FINDINGS
    root = next(t for t in cr.sample_tests if t.occurrence.key == "AWS root")
    assert root.summary("B").value == "Pass" and root.summary("D").value == "Pass"
    assert {r.sub_item for r in root.results if r.attribute_id == "C"
            and r.result.value == "Pass"} == {"2026-02-10", "2026-07-22"}  # both logged


CM01_SAMPLE_FINDINGS = {
    ("A", "ledger-api#419"),  # no change ticket referenced
    ("C", "ledger-api#419"),
}
CM01_OUTSIDE_FINDINGS = {("C", "ledger-api#439")}  # ticket approved by the change author


def test_demo_cm01_seed_puts_planted_exceptions_in_sample(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "CM-01")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert cr.sample.seed_material == "20261219:CM-01"
    assert (cr.sample.population_size, len(cr.sample.items)) == (52, 25)
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == CM01_SAMPLE_FINDINGS
    assert cr.conclusion.value.startswith("Exceptions")
    history = next(r for r in cr.ipe_results if r.check_id == "IPE-CM01-02/recon-service")
    assert not history.differences  # no direct pushes: CM-03 enforces pull requests


def test_demo_cm01_full_population_finds_outside_sample(demo_run_full: RunResult) -> None:
    cr = next(c for c in demo_run_full.controls if c.control_id == "CM-01")
    in_sample = {(d.attribute_id, d.occurrence_key) for d in cr.deviations if d.in_sample}
    outside = {(d.attribute_id, d.occurrence_key) for d in cr.deviations if not d.in_sample}
    assert in_sample == CM01_SAMPLE_FINDINGS
    assert outside == CM01_OUTSIDE_FINDINGS
    emergency = [t for t in [*cr.sample_tests, *cr.outside_tests]
                 if t.summary("C").value == "N/A"]
    assert sorted(t.occurrence.key for t in emergency) == [
        "ledger-api#424", "recon-service#136", "recon-service#139"]


AC04_FINDINGS = {
    ("D", "AWS user:n.patel"),               # DataEngineering granted, not requested
    ("A", "GitHub member:dwhitfield-data"),  # no request
    ("B", "GitHub member:dwhitfield-data"),
}


def test_demo_ac04(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-04")
    assert not cr.ipe_exceptions
    assert {o.key for o in cr.occurrences} == {
        "AWS user:d.whitfield", "AWS user:e.morrison", "AWS user:ext.vendor-dba",
        "AWS user:n.patel", "AWS user:svc-recon-batch", "GitHub member:dwhitfield-data",
        "GitHub member:npatel-kl"}
    assert cr.sample is not None and len(cr.sample.items) == 7  # population <= 25
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == AC04_FINDINGS
    created = next(r for r in cr.ipe_results if r.check_id == "IPE-AC04-01")
    assert [(d.key, d.explained) for d in created.differences] == [("ext.vendor-dba", True)]


AC05_FINDINGS = {
    ("A", "IAM user:svc-monitoring", ""),       # owner left 2026-09-11
    ("B", "IAM user:svc-legacy-ftp", "key 1"),  # 144 days old
}


def test_demo_ac05(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-05")
    assert not cr.ipe_exceptions
    assert len(cr.occurrences) == 8
    assert {(d.attribute_id, d.occurrence_key, d.sub_item) for d in cr.deviations} == AC05_FINDINGS


CM02_SAMPLE_FINDINGS = {("A", "ledger-api#421")}  # approver also pushed commits to the PR
CM02_OUTSIDE_FINDINGS = {("B", "ledger-api#435")}  # author merged own PR


def test_demo_cm02(demo_run: RunResult, demo_run_full: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "CM-02")
    assert not cr.ipe_exceptions
    assert cr.sample is not None and cr.sample.seed_material == "20261219:CM-02"
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == CM02_SAMPLE_FINDINGS
    full = next(c for c in demo_run_full.controls if c.control_id == "CM-02")
    outside = {(d.attribute_id, d.occurrence_key) for d in full.deviations if not d.in_sample}
    assert outside == CM02_OUTSIDE_FINDINGS
    # CM-01 and CM-02 share the branch history evidence instead of capturing it twice.
    commits = [e for e in demo_run.ctx.store.records
               if e.raw_path.endswith("repos_ledger-api_commits.json")]
    assert len(commits) == 1 and commits[0].controls == ["CM-01", "CM-02", "CM-04"]


def test_demo_ac06(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-06")
    assert not cr.ipe_exceptions and cr.sample is not None and cr.sample.population_size == 2
    assert cr.sample.method.startswith("Not sampled")
    _assert_every_attribute_passed(cr)
    trail = [e for e in demo_run.ctx.store.records
             if e.raw_path.endswith("LookupEvents_EventSource_iam.amazonaws.com.json")]
    assert len(trail) == 1 and {"AC-02", "AC-04", "AC-06"} <= set(trail[0].controls)


AC07_FINDINGS = {
    ("A", "Database user:ledger-prod/m_haddad"),    # developer write access, not on register
    ("B", "Database user:ledger-prod/dba_shared"),  # shared DBA login
}


def test_demo_ac07(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-07")
    assert not cr.ipe_exceptions
    assert cr.sample is not None and cr.sample.population_size == 10
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == AC07_FINDINGS


AC08_SAMPLE_FINDINGS = {
    ("A", "UAR-FY26-Q4", "user:d.whitfield"),    # omitted from the listing (AC-01 IPE)
    ("A", "UAR-FY26-Q4", "user:svc-recon-batch"),
}


def test_demo_ac08(demo_run: RunResult, demo_run_full: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-08")
    assert not cr.ipe_exceptions
    assert cr.sample is not None and cr.sample.seed_material == "20261219:AC-08"
    assert {(d.attribute_id, d.occurrence_key, d.sub_item)
            for d in cr.deviations} == AC08_SAMPLE_FINDINGS
    full = next(c for c in demo_run_full.controls if c.control_id == "AC-08")
    outside = {(d.attribute_id, d.occurrence_key, d.sub_item)
               for d in full.deviations if not d.in_sample}
    assert outside == {("B", "UAR-FY26-Q2", "user:r.castillo")}
    trail = [e for e in demo_run.ctx.store.records
             if e.raw_path.endswith("LookupEvents_EventSource_iam.amazonaws.com.json")]
    assert len(trail) == 1 and {"AC-02", "AC-04", "AC-06", "AC-08"} <= set(trail[0].controls)


def test_demo_ac09(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "AC-09")
    assert not cr.ipe_exceptions
    _assert_every_attribute_passed(cr)
    trail_list = next(r for r in cr.ipe_results if r.check_id == "IPE-AC09-01")
    assert [d.key.rsplit("/", 1)[-1] for d in trail_list.explained] == ["eu-sandbox-trail"]


def test_demo_cm03(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "CM-03")
    assert not cr.ipe_exceptions
    _assert_every_attribute_passed(cr)


CM04_FINDINGS = {
    ("A", "ledger-api#424"),  # CHG-2014 approved 4 business days after deployment
    ("B", "recon-service#139"),  # CHG-2053 records no emergency reason
}


def test_demo_cm04(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "CM-04")
    assert not cr.ipe_exceptions
    assert cr.sample is not None and cr.sample.population_size == 3
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == CM04_FINDINGS
    tickets = next(r for r in cr.ipe_results if r.check_id == "IPE-CM04-02")
    assert [d.key for d in tickets.explained] == ["CHG-2061"]  # cancelled, never deployed


def test_demo_op01(demo_run: RunResult, demo_run_full: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "OP-01")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert (cr.sample.population_size, len(cr.sample.items)) == (971, 20)
    _assert_every_attribute_passed(cr)
    keys = {t.occurrence.key: t for t in cr.sample_tests}
    # Planted non-exceptions in the sample: ticketed and resolved, and retried in the window.
    assert keys["ledger-prod 2025-10-16 05:00"].summary("B").value == "Pass"
    assert "after 1 failed attempt" in keys["kestrel-finance-exports 2026-03-09 05:00"] \
        .results[0].comment
    full = next(c for c in demo_run_full.controls if c.control_id == "OP-01")
    assert not full.deviations
    partial = next(t for t in full.outside_tests
                   if t.occurrence.key == "kestrel-finance-exports 2026-05-07 05:00")
    assert partial.summary("B").value == "Pass"  # INC-3094 resolved the next business day


OP02_SAMPLE_FINDINGS = {("A", "ledger-prod 2026-01-01 to 2026-03-31")}  # no restore test
OP02_OUTSIDE_FINDINGS = {
    ("B", "recon-prod 2026-01-01 to 2026-03-31"),  # log says Pass, restore job FAILED
}


def test_demo_op02(demo_run: RunResult, demo_run_full: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "OP-02")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert (cr.sample.population_size, len(cr.sample.items)) == (10, 2)
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == OP02_SAMPLE_FINDINGS
    retest = next(t for t in cr.sample_tests
                  if t.occurrence.key == "recon-prod 2025-10-01 to 2025-12-31")
    assert retest.summary("B").value == "Pass"  # failed, ticketed (INC-3112), retested
    restores = next(r for r in cr.ipe_results if r.check_id == "IPE-OP02-02")
    assert len(restores.explained) == 1  # operational restore under INC-3118
    full = next(c for c in demo_run_full.controls if c.control_id == "OP-02")
    outside = {(d.attribute_id, d.occurrence_key) for d in full.deviations if not d.in_sample}
    assert outside == OP02_OUTSIDE_FINDINGS


OP03_SAMPLE_FINDINGS = {("A", "ar-invoice-sync 2025-10-20 12:00")}  # failed, no incident
OP03_OUTSIDE_FINDINGS = {("B", "gl-nightly-close 2026-03-06 02:30")}  # resolved 3 days late


def test_demo_op03(demo_run: RunResult, demo_run_full: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "OP-03")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert (cr.sample.population_size, len(cr.sample.items)) == (2426, 25)
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == OP03_SAMPLE_FINDINGS
    status = {t.occurrence.key: t.occurrence.fields["Status"] for t in cr.sample_tests}
    assert status["gl-nightly-close 2026-01-10 02:30"] == "Failed (FAILED)"  # ticketed, rerun
    assert status["gl-nightly-close 2026-02-21 02:30"] == "Missed"  # ticketed, run manually
    changes = next(r for r in cr.ipe_results if r.check_id == "IPE-OP03-03")
    assert len(changes.explained) == 8  # set-up, reschedule, target change, pauses (OP-04)
    full = next(c for c in demo_run_full.controls if c.control_id == "OP-03")
    outside = {(d.attribute_id, d.occurrence_key) for d in full.deviations if not d.in_sample}
    assert outside == OP03_OUTSIDE_FINDINGS


def test_demo_op04(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "OP-04")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert (cr.sample.population_size, len(cr.sample.items)) == (6, 6)  # all changes tested
    _assert_every_attribute_passed(cr)
    tickets = next(r for r in cr.ipe_results if r.check_id == "IPE-OP04-03")
    assert [d.key for d in tickets.explained] == ["CHG-2064"]  # cancelled, never made


OP05_SAMPLE_FINDINGS = {("C", "INC-3057"),  # P1 with no root cause
                        ("B", "INC-3062")}  # P2 resolved in 6 business days (SLA 3)


def test_demo_op05(demo_run: RunResult, demo_run_full: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "OP-05")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert (cr.sample.population_size, len(cr.sample.items)) == (51, 25)
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == OP05_SAMPLE_FINDINGS
    scope = next(r for r in cr.ipe_results if r.check_id == "IPE-OP05-03")
    assert [d.key for d in scope.explained] == ["INC-3077", "INC-3109"]  # cancelled
    full = next(c for c in demo_run_full.controls if c.control_id == "OP-05")
    assert not full.outside_deviations


SD01_FINDINGS = {
    ("A", "REL-103"),            # UAT signed off by an engineer
    ("A", "ledger-api v5.0.0"),  # major release on GitHub, not in the register
    ("B", "ledger-api v5.0.0"),
    ("C", "ledger-api v5.0.0"),
}


def test_demo_sd01(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "SD-01")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert (cr.sample.population_size, len(cr.sample.items)) == (6, 6)
    assert {(d.attribute_id, d.occurrence_key) for d in cr.deviations} == SD01_FINDINGS
    github = next(r for r in cr.ipe_results if r.check_id == "IPE-SD01-02")
    assert sorted(d.key for d in github.explained) == ["REL-105", "ledger-api v5.0.0"]


def test_demo_sd02(demo_run: RunResult) -> None:
    cr = next(c for c in demo_run.controls if c.control_id == "SD-02")
    assert not cr.ipe_exceptions
    assert cr.sample is not None
    assert (cr.sample.population_size, len(cr.sample.items)) == (3, 3)
    _assert_every_attribute_passed(cr)
    redone = next(r for r in cr.ipe_results if r.check_id == "IPE-SD02-03")
    assert (redone.count_a, redone.count_b) == (6, 6)
    manifest = {e["raw_path"] for e in json.loads(
        (demo_run.run_dir / "run_manifest.json").read_text(encoding="utf-8"))["evidence"]}
    assert len([p for p in manifest if "/migrations/" in p]) == 12  # extracts are hashed


def test_controls_share_evidence_without_duplicates(demo_run: RunResult) -> None:
    paths = [e.raw_path for e in demo_run.ctx.store.records]
    assert len(paths) == len(set(paths))
    users = next(e for e in demo_run.ctx.store.records if e.raw_path.endswith("ListUsers.json"))
    assert users.controls == ["AC-01", "AC-02", "AC-03", "AC-04", "AC-05", "AC-06",
                              "AC-07", "AC-08"]


def test_cli_demo_and_verify(tmp_path: Path) -> None:
    runner = CliRunner()
    res = runner.invoke(app, ["run", "--demo", "--out", str(tmp_path), "--strict-ipe"])
    assert res.exit_code == 0, res.output
    run_dir = next(tmp_path.iterdir())
    assert (run_dir / "workpapers" / "AC-01_User_access_review.xlsx").exists()
    res = runner.invoke(app, ["verify", str(run_dir)])
    assert res.exit_code == 0 and "OK" in res.output


def test_cli_requires_demo_or_config() -> None:
    res = CliRunner().invoke(app, ["run"])
    assert res.exit_code != 0


def _hashes(root: Path) -> dict[str, str]:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and p.name != "itgc.demo.yaml"}


def test_committed_demo_data_matches_generator(tmp_path: Path) -> None:
    """Fixtures are byte-stable: regenerating gives identical files and hashes."""
    spec = importlib.util.spec_from_file_location("gen", ROOT / "scripts" /
                                                  "generate_demo_data.py")
    assert spec and spec.loader
    gen = importlib.util.module_from_spec(spec)
    sys.modules["gen"] = gen
    try:
        spec.loader.exec_module(gen)
        gen.generate(tmp_path)
    finally:
        sys.modules.pop("gen", None)
    assert _hashes(tmp_path) == _hashes(demo_data_dir())


@pytest.mark.parametrize("path", sorted(p.name for p in (demo_data_dir() / "client").glob("*.csv")))
def test_demo_csvs_have_lf_line_endings(path: str) -> None:
    assert b"\r\n" not in (demo_data_dir() / "client" / path).read_bytes()
