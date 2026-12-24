# ITGC Evidence-as-Code

[![CI](https://github.com/WilliamAsare/itgc-evidence-as-code/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/WilliamAsare/itgc-evidence-as-code/actions/workflows/ci.yml?query=branch%3Amain)
[![Release](https://img.shields.io/github/v/release/WilliamAsare/itgc-evidence-as-code)](https://github.com/WilliamAsare/itgc-evidence-as-code/releases/latest)
[![License: MIT](https://img.shields.io/github/license/WilliamAsare/itgc-evidence-as-code)](LICENSE)
[![Python](https://img.shields.io/python/required-version-toml?tomlFilePath=https%3A%2F%2Fraw.githubusercontent.com%2FWilliamAsare%2Fitgc-evidence-as-code%2Fmain%2Fpyproject.toml)](pyproject.toml)
[![Coverage](https://img.shields.io/endpoint?url=https%3A%2F%2Fraw.githubusercontent.com%2FWilliamAsare%2Fitgc-evidence-as-code%2Fbadges%2Fcoverage.json)](https://github.com/WilliamAsare/itgc-evidence-as-code/actions/workflows/ci.yml?query=branch%3Amain)

Most "compliance automation" pulls a list of users and calls it evidence. An
external auditor can't rely on that list until they know it is **complete and
accurate**. That is the IPE (information produced by the entity) problem, and
it is where ITGC testing usually stalls.

This tool treats every population as IPE:

- **Raw output is saved before parsing and hashed (SHA-256).** Each file is
  recorded with the exact API call or report, the UTC timestamp, the identity
  that ran it, and its record count.
- **Each population is reconciled to an independent source** before any
  testing. For example, IAM `ListUsers` vs the credential report, or the access
  review listing vs IAM as at the listing date.
- **An unreconciled difference is an IPE exception.** It is written into the
  workpaper first, and the control is **never concluded "Effective"** while one
  is open. The workpaper lists the alternative procedures that would be needed.

The output is a Big 4-style Excel workpaper per control (Summary, Population,
IPE Validation, Sample, Test Results, Exceptions), a roll-up with a deficiency
listing, and a one-page Markdown summary. The tool never classifies severity: the
deficiency listing has blank columns for the auditor to record the
classification, compensating controls, accounts and assertions affected,
likelihood and magnitude, remediation, and conclusion.

## 30-second demo

Synthetic data, no credentials:

```bash
python -m venv .venv && source .venv/Scripts/activate   # Windows Git Bash / MSYS2
pip install -e .
itgc run --demo --full-population
```

The headline finding is an IPE exception: the Q4 access review listing is missing
two accounts that existed in IAM. AC-01 is therefore reported as *Not concluded:
IPE exception unresolved*, even though testing still found a self-review and
unactioned removals.

Of the other 19 controls, 6 conclude *Effective* and 13 conclude *Exceptions
noted*, each with one or two planted exceptions. For five controls,
`--full-population` also finds an exception outside the sample. See
[docs/demo-data.md](docs/demo-data.md) for every planted exception and which
controls are clean.

Every output reports failed items and failed attributes separately, in and
outside the sample. One access review that fails two attributes is one item with
exceptions and two attribute deviations.

```bash
itgc verify runs/<run id>     # recompute every evidence hash and the manifest hash
itgc list-controls
itgc mappings --control AC-02   # COBIT 2019 and NIST SP 800-53 Rev. 5 references
```

## Options that matter to an auditor

| Option | Effect |
|---|---|
| `--full-population` | Also tests attributes that can be evaluated automatically for every occurrence outside the sample. The sample remains the test of record; deviations found outside it are listed separately on the Exceptions tab and prevent an "Effective" conclusion. |
| `--strict-ipe` | Does not test a control at all while its population has an unresolved IPE exception (the default is to test and qualify the result). |
| `--config itgc.yaml` | Engagement settings: audit period, sampling seed, SLAs, holidays, AWS profile, client report paths. See `itgc.example.yaml`. |

Sampling is random with a documented seed (`"<seed>:<control id>"`). Rerunning
with the same configuration reproduces the selection exactly.

## Run output

```
runs/<run id>/
  run_manifest.json (+ .sha256)  tool version, config + hash, seed, every evidence record
  evidence/SHA256SUMS            verifiable with sha256sum, no tool needed
  evidence/aws/iam/...           raw API output, byte-for-byte
  evidence/client/...            client-provided reports, byte-for-byte
  workpapers/AC-01_User_access_review.xlsx
  ITGC_Rollup.xlsx
  summary.md
```

## Controls

| Phase | Controls | Status |
|---|---|---|
| 1 | AC-01 user access review | Done |
| 1 | AC-02 terminated user access removal | Done |
| 1 | AC-03 privileged access | Done |
| 1 | CM-01 change authorization and testing | Done |
| 2 | AC-04 new user provisioning | Done |
| 2 | AC-05 service and generic accounts | Done |
| 2 | CM-02 segregation of duties in change management | Done |
| 3 | AC-06 authentication configuration | Done |
| 3 | AC-07 privileged database access | Done |
| 3 | AC-08 access recertification completeness | Done |
| 3 | AC-09 security and audit logging | Done |
| 3 | CM-03 branch protection and deployment configuration | Done |
| 3 | CM-04 emergency changes | Done |
| 4 | OP-01 backup monitoring | Done |
| 4 | OP-02 backup restore testing | Done |
| 4 | OP-03 job and batch monitoring | Done |
| 4 | OP-04 job scheduling changes | Done |
| 4 | OP-05 incident and problem management | Done |
| 5 | SD-01 new system implementation | Done |
| 5 | SD-02 data migration and conversion | Done |
| 5 | Framework mappings (COBIT 2019, NIST SP 800-53 Rev. 5) | Done |

All of the above shipped in v1.0.0. [CHANGELOG.md](CHANGELOG.md) lists what
changed in each release. Every run manifest records the tool version, so you
can match a set of workpapers to its release there.

## Framework mappings

Every control maps to COBIT 2019 management practices and NIST SP 800-53
Rev. 5 controls. Each link has a coverage rating (Direct or Partial) and a
one-line rationale. The mappings are data, not code: they are in
`src/itgc/data/frameworks/*.yaml`. To add a framework such as ISO 27001, list
your own file under `framework_mappings` in the config. The mappings appear in
these places:

- the Summary tab of each workpaper;
- a Framework Mappings sheet in the roll-up;
- the deficiency listing, so findings can be reported by framework;
- `summary.md`, as a pointer to the roll-up sheet;
- the run manifest, with each mapping file's SHA-256.

The loader rejects a reference that is not in the framework's catalog, and
the tests fail if any control is unmapped. See
[docs/framework-mappings.md](docs/framework-mappings.md) for the full matrix.

Each control is a plugin: a folder under `src/itgc/controls/` with a
`definition.yaml` (objective, risk, attributes, IPE checks, in audit language)
and a `control.py`. The engine discovers controls automatically. Controls
depend on capabilities (`IdentityDirectory`, `HRSystem`, `AccessReviewSource`),
not vendors, so Entra ID or Okta can be added as adapters later.

Change tickets, access requests and incidents can come from CSV exports or straight
from **Jira Cloud** (see the `jira:` section of `itgc.example.yaml`). With Jira, approval
is taken from the issue
history (who moved the ticket to Approved, and when), which users cannot edit. The
JQL, created-date window and raw responses are saved as evidence, and any status,
change type, priority, system, account type or hidden user email the configuration
does not map stops the run before testing.

## Safety

- **Read-only, enforced:** a botocore hook rejects any AWS operation outside a
  read-only allow-list before the request is sent. The GitHub client refuses
  anything but GET, and so does the Jira client.
- **Job history beyond the API's reach:** AWS Backup's `ListBackupJobs` returns
  only the last 30 days. OP-01 therefore takes the period's jobs from the
  client's retained history, such as AWS Backup Audit Manager reports. It
  validates that history against the API's 30-day window, and against the
  runs the backup plans scheduled. OP-03 does the same for Step Functions,
  which keeps execution history for 90 days.
- **No credentials in config:** AWS auth comes from your profile or environment;
  GitHub from `GITHUB_TOKEN`; Jira from `JIRA_EMAIL` and `JIRA_API_TOKEN` (an API
  token for a user who can browse the change projects). Three queries need an organization owner token:
  2FA status (AC-03), the 2FA requirement setting (AC-06), and the org audit
  log (AC-04, CM-03), which also needs the `read:audit_log` scope and GitHub
  Enterprise Cloud. Branch protection and ruleset bypass lists (CM-03) need
  read access to repository administration; a token without it is reported as
  an IPE exception, not as an unprotected branch.
- **Run output is git-ignored.**

## Development

Requires Python 3.11+. See [CONTRIBUTING.md](CONTRIBUTING.md) for the ground rules,
how to add a control, and the release process. To report a vulnerability, see
[SECURITY.md](SECURITY.md).

```bash
pip install -e ".[dev]"
pytest
pytest --cov --cov-report=term-missing   # with coverage; fails below 95%
ruff check src tests scripts && mypy
python scripts/generate_demo_data.py   # regenerate fixtures (byte-stable)
```

CI (`.github/workflows/ci.yml`) runs ruff and mypy, pytest on Python 3.11 to 3.13,
checks that regenerating the demo data changes nothing, and runs the demo end
to end with `itgc verify`.

CI fails if test coverage drops below 95% (`fail_under` in `pyproject.toml`).
On each push to `main`, it also publishes test coverage to the `badges` branch,
which feeds the coverage badge. The exact figures are in the run summary.

Dependabot (`.github/dependabot.yml`) checks the Python dependencies and GitHub
Actions weekly and opens PRs, which must pass CI to merge.
