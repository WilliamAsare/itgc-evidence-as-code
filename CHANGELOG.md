# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

The tool version is recorded in every run manifest and workpaper, so the
version of the tool behind a set of workpapers can always be looked up here.

## [Unreleased]

## [1.4.0] - 2026-12-23

Changes from an audit manager's review of the demo output.

### Added

- **Deficiency listing:** six blank, shaded columns for the auditor to complete:
  deficiency classification (a dropdown with control deficiency, significant
  deficiency and material weakness), compensating controls, financial statement
  accounts and assertions affected, likelihood and magnitude, remediation status
  and date, and auditor conclusion and initials. A note at the top says severity
  is auditor judgment and is not determined by the tool.

### Changed

- **Item-level and attribute-level results are separate.** "Deviations (sample)"
  counted failed attributes, so it could be higher than items tested. The
  Summary, Test Results and Exceptions tabs, the roll-up, `summary.md` and the
  terminal table now show items tested, items with exceptions and attribute
  deviations in the sample, and the last two outside it. Anything that parses
  `summary.md` or the roll-up's Control Summary by column needs updating.
- **The "Preliminary classification" column is gone** from the Exceptions tab and
  the deficiency listing. The auditor's columns on the listing replace it.
- **The demo is more realistic.** AC-06, AC-09, CM-03, OP-01, OP-04 and SD-02 now
  conclude "Effective". The other controls have one or two items with planted
  exceptions each, down from as many as six. AC-01's IPE exception and the
  sampling seed are unchanged. `docs/demo-data.md` lists every planted
  exception.
- The terminal table fits an 80-column window, with one line per control.

## [1.3.3] - 2026-12-23

Fixes four reporting issues found on a consolidated live run. Test results and
conclusions are unchanged.

### Fixed

Found on a consolidated live run, where AC-03 listed 854 root events for one
day.

- The "one-page" run summary (`summary.md`) printed every deviation in full:
  77 KB on the live run and 197 lines for the demo. It now gives one line per
  control with findings (IPE exceptions, deviations by attribute, in and
  outside the sample, and up to four items), and points to the workpapers
  for detail. The framework table moved out of the summary; it is in the
  roll-up's Framework Mappings sheet. The demo summary is now 63 lines.
- AC-03 put the root event timeline before its conclusion, so a shortened
  view showed hundreds of events before saying whether the day was logged.
  Each root day now leads with the event count and the conclusion, followed
  by the full timeline.
- Workpaper cells longer than Excel's 32,767-character limit, past which
  Excel reports the workbook as corrupt, are now truncated with a note
  pointing to the cited evidence. The live run had already reached 26,914.
- AC-06 worded a missing password policy as "Maximum age not set exceeds the
  standard's 90 days", and lowercased acronyms after the first word. It now says
  what the gap means ("Passwords never expire (standard: at most 90 days)").
  Results are unchanged.

## [1.3.2] - 2026-12-23

Fixes five issues found running AC-08 and AC-03 against a real AWS account and GitHub
organization.

### Fixed

Found on a live run of AC-08 against a sandbox AWS account; none of them
showed in the moto-backed or synthetic tests.

- CloudTrail event times were kept in the local time zone of the machine
  running the tool (boto3 returns them that way) but labelled UTC in the
  workpapers. All AWS times are now converted to UTC.
- CloudTrail names an IAM principal several ways (name, ARN, and unique ID
  such as `AROA...`) in no fixed order, and AC-02, AC-04 and AC-08 took the
  first one. AC-08 reported real roles as created-and-never-deleted under
  their unique IDs, and failed to roll deleted roles back into the system
  list. Events are now matched on the plain name.
- AC-08 raised one IPE exception per principal created before CloudTrail's
  event history began, duplicating the coverage exception already raised by
  IPE-AC08-01. IPE-AC08-02 now expects creation events only within the
  history CloudTrail holds.
- A control missing a required source (for example AC-03 without a GitHub
  organisation) failed with a traceback after other controls' evidence had
  been extracted, leaving an empty run directory. Sources are now checked
  for every selected control before collection, and the CLI reports a
  one-line configuration error.
- AC-03 raised an IPE exception (IPE-AC03-04, "duplicate key") for a GitHub
  owner who does not have 2FA, because that person is on both the owner and
  the 2FA-disabled lists. They are now counted once; the missing 2FA remains
  a deviation under attribute B, where it belongs. Found on a live run.

## [1.3.1] - 2026-12-21

Fixes two issues found on the first live run against a real AWS account.

### Fixed

- AC-09 named the account `(unknown)` when it had no CloudTrail trails, the
  very case the control exists to catch, because the account ID was read only
  from trail ARNs. It now falls back to the identity that ran the extraction.
  Found on the first live run against a sandbox AWS account.
- AC-01 passed reviewer independence (attribute B) for a review whose listing
  had no line items, with nothing compared. It is now N/A, pointing to the
  listing completeness check (IPE-AC01-05). Also found on the live run.

## [1.3.0] - 2026-12-21

Adds Jira Cloud as a source for incidents.

### Added

- **Jira Cloud as an incident source** for OP-01, OP-02, OP-03 and OP-05, as
  an alternative to the CSV export (`jira.incidents` in the config). The
  extraction is recorded and hashed like the other Jira sources, with the
  window under `opened_from` and `opened_to`, so the existing incident export
  integrity check applies unchanged. Incidents carry no approval, so no issue
  histories are read.
  - The resolution time comes from `resolutiondate` by default, which Jira
    sets itself when a resolution is set; another date-time field can be
    configured.
  - Field IDs are configured for category, priority, affected system,
    related job or resource, and root cause. Priorities are mapped to P1-P4;
    a blank priority is kept as not assigned, which OP-05 tests.
  - Unmapped statuses or priorities, incidents with no category, or hidden
    emails not in the account email file stop the run before testing.
  - OP-05 checks the incident key sequence for gaps. Issues that a `jql`
    filter leaves out of a shared project show as gaps, so a dedicated
    incident project works best.

### Changed

- The Jira approval settings now belong only to the sources that have an
  approval (change tickets and access requests). Existing configurations are
  unaffected.

## [1.2.0] - 2026-12-21

Adds Jira Cloud as a source for access requests.

### Added

- **Jira Cloud as an access request source** for AC-04, as an alternative to
  the CSV export (`jira.access_requests` in the config). It works like the
  Jira change ticket source: approval from the issue history by default, raw
  responses saved and hashed as evidence, and the existing access request
  export integrity check applied unchanged.
  - Field IDs are configured for the system, account name, account type,
    access requested and the person the access is for. Access requested can
    be a multi-select or labels field, or text separated by `;` or new lines.
  - Systems (AWS or GitHub), account types and statuses are mapped
    explicitly. An unmapped value, a request with no account name or no
    requested-for user, or a hidden email not in the account email file,
    stops the run before testing and lists what to fix.

## [1.1.0] - 2026-12-21

Adds Jira Cloud as a source for change tickets.

### Added

- **Jira Cloud as a change ticket source** for CM-01, CM-04 and OP-04, as an
  alternative to the CSV export (`jira:` in the config; credentials from
  `JIRA_EMAIL` and `JIRA_API_TOKEN`). The client is GET-only.
  - Approval comes from the issue history by default: the first move into an
    approval status, by whom and when. Approver and time fields can be used
    instead.
  - The JQL, the created-date window (the period plus a configurable lookback
    and lookahead) and the raw search and history responses are saved and
    hashed as one evidence file. The existing ticket export integrity check
    applies unchanged.
  - Statuses and change types are mapped explicitly. An unmapped value, or a
    user whose email Jira hides and who is not in the optional account email
    file, stops the run before testing and lists what to map.
- `change_ticket_keys`: the ticket key prefixes searched for in pull request
  titles, branches and commit messages. Previously only `CHG-` was recognized;
  the default is now the Jira projects when Jira is configured, else `CHG`.

## [1.0.3] - 2026-12-20

Security release: fixes spreadsheet formula injection in workpapers. Upgrade
from any earlier version.

### Added

- `CONTRIBUTING.md`: ground rules (read-only, no credentials, IPE before
  testing), setup, the checks CI runs, adding a control or framework mapping,
  demo data and the release process. Linked from the README.
- `SECURITY.md`: supported versions, private reporting through GitHub, scope,
  and how the tool protects itself. Private vulnerability reporting, Dependabot
  alerts and Dependabot security-fix PRs are enabled on the repository.

### Security

- **Spreadsheet formula injection in workpapers (CWE-1236).** Text from client
  reports, IAM, GitHub and tickets was written to Excel as-is, and text starting
  with `=` was stored as a formula. A crafted value, such as an IAM user name or
  a pull request title, could become a live formula in a workpaper, for example
  one that sends cell contents to an outside site. Text starting with `=`, `+`,
  `-`, `@`, a tab or a carriage return is now stored as literal text with
  Excel's quote prefix. Workpapers from earlier versions may contain such
  formulas.

## [1.0.2] - 2026-12-20

Fixes demo results that changed depending on the day the demo was run.

### Added

- Python version badge in the README, read from `requires-python` in
  `pyproject.toml`.
- Coverage badge in the README. CI measures test coverage on Python 3.12,
  shows it in the run summary, and on each push to `main` publishes it to the
  `badges` branch for the badge.
- Coverage floor of 95%: CI, and a local `pytest --cov`, fail if test coverage
  drops below it (`fail_under` in `pyproject.toml`).
- Dependabot version updates for the Python dependencies in `pyproject.toml`
  and for GitHub Actions, checked weekly. Minor and patch updates are grouped
  into one PR per ecosystem.

### Fixed

- **Demo results drifted with real time.** AC-02, AC-03, AC-04, AC-06, AC-08 and
  AC-09 measured "now" from when the run started, but the bundled demo data is a
  snapshot taken at a fixed time. From 2026-12-20, AC-09's log delivery check
  reported every trail as stale, so the demo concluded AC-09 "Not concluded: IPE
  exception unresolved" and CI failed. Controls now measure from `as_of`: the run
  start for live runs (unchanged), and the snapshot time (2026-12-19 15:30:14
  UTC) for the demo. The time is shown in each workpaper, `summary.md` and the run
  manifest (`data_as_of_utc`).

## [1.0.1] - 2026-12-20

No functional changes: the tool behaves exactly as in 1.0.0. This release
ships the license and documentation added since 1.0.0.

### Added

- `LICENSE` file with the MIT license text, matching the license
  declared in `pyproject.toml`.
- `CHANGELOG.md`, linked from the README.
- CI, release and license badges in the README.

## [1.0.0] - 2026-12-20

First release. Collects ITGC evidence from AWS, GitHub and client-provided
reports, validates every population (IPE), tests the controls and produces
auditor-ready workpapers.

### Added

#### Controls

- **Access to programs and data:**
  - AC-01 user access review
  - AC-02 terminated user access removal
  - AC-03 privileged access
  - AC-04 new user provisioning
  - AC-05 service and generic accounts
  - AC-06 authentication configuration
  - AC-07 privileged database access
  - AC-08 periodic access recertification completeness
  - AC-09 security and audit logging
- **Program changes:**
  - CM-01 change authorization and testing
  - CM-02 segregation of duties in change management
  - CM-03 branch protection and deployment configuration
  - CM-04 emergency changes
- **Computer operations:**
  - OP-01 backup monitoring
  - OP-02 backup restore testing
  - OP-03 job and batch monitoring
  - OP-04 job scheduling changes
  - OP-05 incident and problem management
- **System development:**
  - SD-01 new system implementation
  - SD-02 data migration and conversion

#### IPE validation

- **Reconciliation:** every population is reconciled to at least one
  independent source before it is tested (for example, IAM users against the
  credential report).
- **Recorded for each population:** source, exact API call or report
  parameters, UTC timestamp and record count.
- **IPE exceptions:** each mismatch is flagged as an IPE exception, with the
  alternative procedures needed to resolve it. A control with an unresolved
  IPE exception is concluded "Not concluded: IPE exception unresolved", never
  "Effective".
- **SD-02 re-performance:** SD-02 recomputes record counts, control totals and
  hash totals from the migration's source and target extract files.

#### Evidence integrity

- **Raw evidence:** API output and client reports are saved byte for byte,
  each with a SHA-256 hash. `evidence/SHA256SUMS` can be checked with
  `sha256sum`.
- **Run manifest:** records the tool version, git commit, config and its
  hash, sampling seed, options and every evidence record, and has its own
  hash.
- **Freezing:** evidence is hashed and frozen before testing starts, and any
  capture after that point is refused.
- **`itgc verify`:** recomputes every evidence hash and the manifest hash.

#### Sampling and testing

- **Sample sizes by frequency:** annual 1, quarterly 2, monthly 2, weekly 5,
  daily 20, recurring 25. Configuration controls are tested in full.
- **Reproducible selection:** random selection uses a documented seed
  (`<seed>:<control id>`).
- **`--full-population`:** also tests automated attributes for every item
  outside the sample. The sample remains the test of record, and deviations
  outside it are listed separately.
- **`--strict-ipe`:** does not test a control while its population has an
  unresolved IPE exception.
- **Configurable:** audit period, SLAs, holidays and policies are set in the
  config file (see `itgc.example.yaml`).

#### Outputs

- **Workpapers:** one Excel workpaper per control, with Summary, Population,
  IPE Validation, Sample, Test Results and Exceptions tabs.
- **Roll-up workbook:** control summary, deficiency listing (with framework
  references) and framework mappings.
- **`summary.md`:** a one-page Markdown summary for each run.

#### Framework mappings

- **COBIT 2019 and NIST SP 800-53 Rev. 5:** every control is mapped to COBIT
  2019 management practices and NIST SP 800-53 Rev. 5 controls, each with a
  coverage rating (Direct or Partial) and a rationale.
- **Data files:** the mappings are kept in data files
  (`src/itgc/data/frameworks/`). The loader rejects unknown or duplicate
  references.
- **Extra frameworks:** more can be added through `framework_mappings` in the
  config, without code changes.
- **`itgc mappings`:** shows the mappings for each control.

#### Data sources

- **Adapters:** AWS (IAM, CloudTrail, Backup, EventBridge, Step Functions,
  RDS, S3), GitHub (organization, pull requests, branch protection, releases)
  and client-provided CSV reports, each with a metadata file.
- **Capabilities, not vendors:** controls depend on capabilities, so
  providers such as Entra ID, Okta or Jira can be added as adapters.
- **Demo mode:** `--demo` runs on bundled synthetic data for a fictional
  entity, with planted exceptions (see `docs/demo-data.md`). The demo data
  generator is byte-for-byte reproducible.

#### Safety

- **Read-only:** API calls only. The adapters refuse anything other than
  List/Get/Describe (AWS) or GET (GitHub).
- **No stored credentials:** AWS and GitHub credentials are read only from
  environment variables or profiles.

#### Development

- **CI:** ruff, mypy (strict) and pytest on Python 3.11, 3.12 and 3.13. CI
  also checks that the demo data regenerates unchanged and runs a full demo
  with `itgc verify`.

[Unreleased]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.4.0...HEAD
[1.4.0]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.3.3...v1.4.0
[1.3.3]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.3.2...v1.3.3
[1.3.2]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.3.1...v1.3.2
[1.3.1]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.3.0...v1.3.1
[1.3.0]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.2.0...v1.3.0
[1.2.0]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.0.3...v1.1.0
[1.0.3]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.0.2...v1.0.3
[1.0.2]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.0.1...v1.0.2
[1.0.1]: https://github.com/WilliamAsare/itgc-evidence-as-code/compare/v1.0.0...v1.0.1
[1.0.0]: https://github.com/WilliamAsare/itgc-evidence-as-code/releases/tag/v1.0.0
