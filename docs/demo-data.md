# Demo data

`itgc run --demo` runs entirely on synthetic data bundled in
`src/itgc/data/demo/`. The entity, **Kestrel Ledger, Inc.**, and every person
in it are fictional. The data is produced by `scripts/generate_demo_data.py`,
which uses no randomness: regenerating gives byte-identical files and therefore
identical SHA-256 hashes (`tests/test_demo_end_to_end.py` enforces this).

## Engagement settings (from `itgc.demo.yaml`)

| Setting | Value |
|---|---|
| Audit period | FY2026, 2025-10-01 to 2026-09-30 (configurable) |
| Sampling seed | **20261219** |
| Evidence snapshot | IAM as at 2026-12-19 15:30 UTC; credential report generated 15:29:58 UTC |

### Seed choice

Each control's selection is seeded with `"<seed>:<control id>"`, so adding a
control never changes another control's sample.

| Control | Seed material | Population | Selected | Planted exceptions in sample |
|---|---|---:|---|---|
| AC-01 | `20261219:AC-01` | 4 reviews | UAR-FY26-Q3, UAR-FY26-Q4 | Self-review (Q3), unactioned revokes (Q3, Q4) |
| AC-02 | n/a | 9 terminations | All 9 (population does not exceed 25) | All |
| AC-03 | n/a | 11 privileged principals | All 11 (tested in full) | All |
| CM-01 | `20261219:CM-01` | 53 changes | 25 | 4 of 5: direct push (`recon-service@37081c0`), failed CI (`recon-service#126`), no ticket (`ledger-api#419`), late approval (`ledger-api#432`) |

Seed 20261219 meets the CM-01 requirement, so it stays the seed. AC-01's
sample is unchanged.

Two planted exceptions are deliberately left out of the samples, so the demo
also shows what `--full-population` adds:

- AC-01: the Q2 exceptions.
- CM-01: the self-approved ticket on `ledger-api#439`.

The planted CM-01 changes were placed at positions that fall inside or outside
the sample with this seed. The golden tests in `tests/test_demo_end_to_end.py`
pin both outcomes.

## Population sizes

| Dataset | Records |
|---|---:|
| IAM users (`ListUsers`) | 42 (34 human, 8 service under `/service/`) |
| IAM roles (`ListRoles`) | 18 (13 in scope, 5 service-linked excluded) |
| Credential report | 43 (42 users + `<root_account>`) |
| HR roster | 60 employees, 9 terminated in the period |
| Identity correlation register | 43 rows |
| Access reviews | 4 quarterly campaigns, 220 line items |
| Payroll headcount roll-forward | 1 row (FY2026) |
| CloudTrail IAM change events | 25 (`LookupEvents` EventSource=iam), plus one activity query per terminated IAM user |
| GitHub org members | 24 (3 owners, none with 2FA disabled) |
| Privileged access register | 8 entries |
| Root usage log | 1 entry |
| CloudTrail root activity | 5 events on 2 days |
| GitHub repositories | 4 (`ledger-api` and `recon-service` tagged `production`; one docs repo, one archived sandbox) |
| Closed pull requests into `main` | 60 (52 merged in the period, 6 merged outside it, 2 closed without merging) |
| Commits on `main` in the period | 53 (52 squash merges + 1 direct push) |
| Change tickets | 60 |

The CloudTrail fixture assumes event history from 2025-09-01. That stands in
for an organization trail queried through CloudTrail Lake. Live
`LookupEvents` only keeps 90 days, so a live run over a full year raises
IPE-AC02-06. That is deliberate: the removal dates can't be evidenced from that
source alone.

## Planted exceptions

### AC-01 User access review

| Where | Condition | Detected by |
|---|---|---|
| UAR-FY26-Q4 listing | `d.whitfield` (hired 2026-08-03) and `svc-recon-batch` (created 2026-09-15) existed in IAM at the 2026-10-05 extract but are missing from the listing | IPE-AC01-05: **IPE exception**, conclusion "Not concluded" |
| UAR-FY26-Q2 | Signed off 2026-05-22, 52 days after quarter end (policy 30) | Attribute A; outside the sample, found with `--full-population` |
| UAR-FY26-Q3 | The IT Manager (the reviewer) certified their own admin account `m.okafor` | Attribute B, in sample |
| UAR-FY26-Q2 | `j.alvarez` revoked 2026-04-14, removed 2026-05-11: 19 business days (SLA 5) | Attribute C; outside sample |
| UAR-FY26-Q3, Q4 | `t.nguyen` (terminated 2026-05-15) flagged Revoke twice; no ticket, still in IAM | Attribute C reperformance, in sample |

Explained differences, which test that the IPE logic doesn't flag false positives:

- Terminated users deleted after a listing date (`r.castillo`, `b.holt`, `a.kowalski`, `g.ferreira`, `h.lindqvist`, `c.duarte`) appear in earlier listings but not in current IAM. The HR roster explains each one.
- `k.brennan`, `j.alvarez` and `legacy-etl-role` are explained by Revoke decisions with removal dates.
- `y.tanaka` (created 2026-11-02) and `ITGC-Audit-ReadOnly` were created after the Q4 extract and correctly aren't expected in any listing.

### AC-02 Terminated user access removal

The population is 9 terminations in the period. They are all tested, because the
transactional sample size is 25. HR's count agrees to the independent payroll
roll-forward (56 opening + 3 hires - 9 terminations = 50 closing).

| Employee | Condition | Attribute |
|---|---|---|
| `t.nguyen` (term 2026-05-15) | IAM user still has a console password and an active key | A |
| `t.nguyen` | Never removed: about 150 business days at extraction | B |
| `t.nguyen` | Access key used 2026-11-30 (CloudTrail and credential report) | C |
| `r.castillo` (term Fri 2026-02-27) | `DeleteUser` Wed 2026-03-04: 3 business days (SLA 1) | B |
| `b.holt` (term Fri 2026-08-14) | Still a member of the GitHub org | A |
| `b.holt` | API calls Sun 2026-08-16, after termination | C |

These cases test that clean conditions aren't flagged:

- `b.holt`'s IAM deletion on Mon 08-17 is within SLA, so B passes even though C fails.
- `b.holt` also made a call on the termination day itself, which is allowed.
- `h.lindqvist` was removed Fri to Mon, which counts as 1 business day and passes.
- `o.adeyemi` never had an account, so every attribute is N/A, not a pass.

### AC-03 Privileged access

The population is derived from the system: policy analysis, root, and GitHub org
owners. It has 11 principals, all tested (not sampled):

- 5 admin-equivalent IAM users
- 2 admin roles
- root
- 3 GitHub owners

| Principal | Condition | Attribute |
|---|---|---|
| `r.dubois` | Admin-equivalent only through inline policy `ops-break-glass-temp` (`Action:*`, `Resource:*`) and not on the privileged access register. Found because the population comes from policy analysis, not policy names. | A |
| `rkhan-kl` | GitHub organization owner, not on the register | A |
| `p.osei` | In the `Admins` group without MFA | B |
| root | Console sign-in and API calls 2026-07-22 with no break-glass log entry | C |

These cases should pass:

- Root's 2026-02-10 use is logged with ticket ITSD-1121.
- Root has MFA and no access keys.
- `OrganizationAccountAccessRole` and `break-glass-admin` require MFA in their trust policies.
- No GitHub owner has 2FA disabled.

### CM-01 Change authorization and testing

The population is built from the history of `main` for the period, not from the
pull request list. That way a change pushed without a pull request is still
found. The result is 53 changes, sampled 25 (transactional).

| Change | Condition | Attribute | In sample |
|---|---|---|---|
| `recon-service@37081c0` | Pushed directly to `main` by `posei-ops` with no pull request and no ticket. CI ran on the push, so B passes. | A, C | Yes |
| `recon-service#126` | Merged with `unit-tests` failing | B | Yes |
| `ledger-api#419` | "Hotfix" pull request with no ticket in the title, branch or description | A, C | Yes |
| `ledger-api#432` | Ticket CHG-2021 approved about 26 hours after the merge | C | Yes |
| `ledger-api#439` | Ticket CHG-2028 approved by the change author | C | No: found with `--full-population` |

These cases should not be flagged:

- `recon-service#136` is an Emergency ticket approved after the merge. C is N/A
  here because CM-04 tests it.
- `ledger-api#415` and `recon-service#131` reference their ticket only in the
  branch name.
- Some changes have a skipped `codeql` run alongside successful runs.
- PRs merged before or after the period, and PRs closed without merging, are
  excluded. They are listed on the Population tab with the reason.
- Three tickets are not code changes (infrastructure work and one rejected request).

### Planted now for later controls

| Control | Condition |
|---|---|
| AC-05 | `svc-legacy-ftp` access key last rotated 2026-07-28 (144 days at capture) |
