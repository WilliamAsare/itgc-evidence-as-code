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
| AC-04 | n/a | 7 new accounts | All 7 (population does not exceed 25) | All |
| AC-05 | n/a | 8 non-human IAM users | All 8 (tested in full) | All |
| AC-06 | n/a | 2 system configurations | Both (tested in full) | All |
| AC-07 | n/a | 10 principals with production database write access | All 10 (tested in full) | All |
| AC-08 | `20261219:AC-08` | 4 reviews | UAR-FY26-Q4, UAR-FY26-Q3 | Q4 omissions (A), Q3 stale entry (B) |
| AC-09 | n/a | 1 account logging configuration | Tested in full | All |
| CM-01 | `20261219:CM-01` | 53 changes | 25 | 4 of 5: direct push (`recon-service@37081c0`), failed CI (`recon-service#126`), no ticket (`ledger-api#419`), late approval (`ledger-api#432`) |
| CM-02 | `20261219:CM-02` | 53 changes (same as CM-01) | 25 | 3 of 4 planted CM-02 conditions: `ledger-api#421` (A), `recon-service#128` (B), `ledger-api#442` (C) |
| CM-03 | n/a | 2 production branches | Tested in full | All |
| CM-04 | `20261219:CM-04` | 5 changes | All 5 (population below the sample size of 25) | All |
| OP-01 | `20261219:OP-01` | 971 backup runs | 20 (daily) | 2 of 3: failure with no incident (`recon-prod 2025-11-06`), missed run (`ledger-prod 2026-04-14`) |
| OP-02 | `20261219:OP-02` | 10 required restore tests | 2 (quarterly) | 1 of 3: no restore test (`ledger-prod` Q2) |
| OP-03 | `20261219:OP-03` | 2,426 job runs | 25 (recurring) | 1 of 2: failure with no incident (`ar-invoice-sync 2025-10-20 12:00`) |
| OP-04 | `20261219:OP-04` | 6 schedule rule changes | All 6 (population below 25) | 3 of 3 |
| OP-05 | `20261219:OP-05` | 51 incidents | 25 (recurring) | 2 of 4: no root cause (`INC-3057`), resolved late (`INC-3062`) |
| SD-01 | `20261219:SD-01` | 6 implementations | All 6 (population below 25) | All 4 items with findings |
| SD-02 | `20261219:SD-02` | 3 migrations (6 entities) | All 3 (population below 25) | Both migrations with findings |

Seed 20261219 meets the CM-01 requirement, so it stays the seed. AC-01's
sample is unchanged.

Some planted exceptions are deliberately left out of the samples, so the demo
also shows what `--full-population` adds:

- AC-01: the Q2 exceptions.
- CM-01: the self-approved ticket on `ledger-api#439`.
- CM-02: `ledger-api#435`, merged by its author.
- AC-08: the stale `r.castillo` entry in the Q2 listing.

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
| Access reviews | 4 quarterly campaigns, 222 line items |
| Payroll headcount roll-forward | 1 row (FY2026) |
| CloudTrail IAM change events | 35 (`LookupEvents` EventSource=iam: creations, deletions, provisioning grants), plus one activity query per terminated IAM user |
| GitHub org members | 24 (3 owners, none with 2FA disabled) |
| Privileged access register | 8 entries |
| Root usage log | 1 entry |
| CloudTrail root activity | 5 events on 2 days |
| GitHub repositories | 4 (`ledger-api` and `recon-service` tagged `production`; one docs repo, one archived sandbox) |
| Branch protection | `ledger-api` main by a repository ruleset, `recon-service` main by classic branch protection |
| Closed pull requests into `main` | 60 (52 merged in the period, 6 merged outside it, 2 closed without merging) |
| Commits on `main` in the period | 53 (52 squash merges + 1 direct push) |
| Change tickets | 66 (4 Emergency, one of them cancelled; 5 for job schedule rules, one of them cancelled) |
| Pull request records, reviews, commit listings | 52 each (one per merged pull request) |
| GitHub org audit log | 9 events in the period (2 member additions, 4 removals, 1 branch protection override, 2 other) |
| Access requests | 8 |
| CloudTrail trails | 3 listed (2 described in us-east-1, 1 single-region in eu-west-1), 2 log buckets, 3 trail configuration events |
| `ListAccessKeys` | 8 service users, 9 active keys |
| Backup runs | 971 in the period: daily 05:00 UTC for `ledger-prod` and `recon-prod`, `kestrel-finance-exports` from 2026-02-03, 1 on-demand |
| Backup job history | 1,208 jobs, 2025-10-01 to 2026-12-18; `ListBackupJobs` returns 90 (last 30 days) |
| Incidents | 91, numbered INC-3040 to INC-3130 without gaps; 63 opened in the period (51 on financial systems, 10 on other systems, 2 cancelled) |
| Job execution history | 2,967 executions, 2025-10-01 to 2026-12-18; `ListExecutions` returns 613 (closed in the last 90 days) |
| Restore tests | 11 logged (10 in the period), 12 AWS restore jobs |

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

### AC-04 New user provisioning

The population is every account created in the period. It is built from the
systems, not from the request log, so an account created without a request is
still found:

- IAM users with a create date in the period, plus users created and since
  deleted, which are found through CloudTrail `CreateUser`;
- GitHub members added in the period, per the organization audit log.

That gives 7 accounts, all tested.

| Account | Condition | Attribute |
|---|---|---|
| AWS `d.whitfield` | Created 2026-08-03 16:21; request AR-3130 approved 2026-08-04 10:05 | B |
| AWS `e.morrison` | Request AR-3115 approved by Hannah Kim, a peer. The line manager is Grace Lee, and Hannah Kim is not a system owner. | C |
| AWS `n.patel` | Request AR-3101 approved `group:Engineering`, but provisioning also added `DataEngineering`. It was removed on 2026-03-02, so current IAM doesn't show it; only CloudTrail does. | D |
| GitHub `dwhitfield-data` | Added to the organization 2026-08-04 with no access request | A, B |

These cases should not be flagged:

- `ext.vendor-dba` is an external account created 2026-01-05 and deleted
  2026-02-20. It is absent from `ListUsers` and enters the population through
  CloudTrail; IPE-AC04-01 records it as an explained difference. A system owner
  approved it before creation.
- `svc-recon-batch` is a service account approved by a system owner.
- `npatel-kl` was approved by the line manager before being added.
- `y.tanaka` (created 2026-11-02) is outside the period. Rejected request
  AR-3121 is listed for information only.

The GitHub fixture assumes audit log history from 2025-06-01. That stands in
for audit log streaming. The live API keeps about 180 days, so a live run over
a full year raises IPE-AC04-03, the same way CloudTrail `LookupEvents` raises
IPE-AC02-06.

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

- `recon-service#136`, `recon-service#139` and `ledger-api#424` have Emergency
  tickets approved after the merge. C is N/A here because CM-04 tests them.
- `ledger-api#415` and `recon-service#131` reference their ticket only in the
  branch name.
- Some changes have a skipped `codeql` run alongside successful runs.
- PRs merged before or after the period, and PRs closed without merging, are
  excluded. They are listed on the Population tab with the reason.
- Four tickets are not code changes: infrastructure work, one rejected request,
  and one cancelled emergency.

### CM-02 Segregation of duties in change management

CM-02 uses the same 53-change population as CM-01, built from branch history
by shared code, and samples it independently with seed material
`20261219:CM-02`. The pull request list, branch history and commit-to-PR
lookups are captured once and shared with CM-01.

To compare people, the control treats both the PR author and the authors of
the PR's commits as authors. It links logins to employees through the identity
correlation register, so a second account belonging to the author still counts
as the author.

| Change | Condition | Attribute | In sample |
|---|---|---|---|
| `ledger-api#421` | `dibrahim` pushed the final commit and then approved the PR; `bchoi`'s approval is independent, so C passes | A | Yes |
| `recon-service#128` | Merged by its author `cward-kl` after an independent approval | B | Yes |
| `ledger-api#442` | The only approval was on an earlier commit; the final commit was pushed afterwards | C | Yes |
| `ledger-api#435` | Merged by its author `abrooks-kl` | B | No: found with `--full-population` |
| `ledger-api#419` | The CM-01 "Hotfix": no review, merged by its author | B, C | No |
| `recon-service@37081c0` | The CM-01 direct push: pushed by its author, never reviewed | B, C | No |

One case should not be flagged: on `ledger-api#414` the reviewer requested
changes and later approved the final commit, and the author left a comment.
Each reviewer's latest decisive review counts, and comments are ignored.

### AC-05 Service and generic accounts

The population is derived from system data:

- users on the `/service/` path;
- users the identity correlation register does not link to an employee
  (generic or shared accounts);
- employee-linked users with access keys but no console password.

The demo has 8 service users and no generic or programmatic ones. The unit
tests cover those two categories. Every account is tested, with key age and use
measured when the credential report was generated (2026-12-19 15:29 UTC).

| Account | Condition | Attribute |
|---|---|---|
| `svc-datadog-int` | No `owner` tag | A |
| `svc-monitoring` | `owner` tag names Henrik Lindqvist, who left on 2026-09-11. The tag was never updated. | A |
| `svc-legacy-ftp` | Key 1 last rotated 2026-07-28 (144 days; policy 90) | B |
| `svc-backup-agent` | Key 2 created 2026-10-12, active, never used (68 days; policy 45) | C |
| `svc-reporting-etl` | Console password enabled and last used 2026-11-20 | D |

These cases should not be flagged:

- `svc-backup-agent`'s first key is current and in use.
- `svc-recon-batch`'s key was rotated 2026-11-30.
- The other accounts have current, used keys and no console password.
- `IPE-AC05-03` agrees the credential report's active keys to `ListAccessKeys`
  for all 8 accounts.

### AC-06 Authentication configuration

AC-06 compares each system's settings to the company authentication standard
in the `authentication` section of the run config. The demo standard requires
14 characters, all four character classes, a 90-day maximum age, a 24-password
reuse history, MFA, and GitHub 2FA. The population is the AWS account and the
GitHub organization, and both are tested.

| Item | Condition | Attribute |
|---|---|---|
| AWS account | Password policy minimum length is 8 and symbols are not required | A |
| AWS account, `p.osei` | Console password without MFA. This is the AC-03 admin without MFA. | C |
| AWS account, `svc-reporting-etl` | Console password without MFA. This is the AC-05 service account with console access. | C |
| GitHub organization | `two_factor_requirement_enabled` is false. Every member has 2FA today, but nothing requires it. | D |

These cases should not be flagged:

- Rotation (90 days) and reuse prevention (24) meet the standard, so B passes.
- The root user has MFA, and the account summary agrees with the credential
  report (`IPE-AC06-03`).
- CloudTrail shows no password policy change between the period start and
  extraction (`IPE-AC06-04`), so the settings extracted on 2026-12-19 are relied
  on for FY2026. The unit tests cover a change inside the window, which makes
  the control Not concluded.

### AC-07 Privileged database access

RDS has three instances. `ledger-prod` and `recon-prod` are tagged
`environment=production`; `analytics-dev` is not, so it is out of scope. The
client's database account export (`client/db_accounts.csv`) covers the two
production databases.

The population has 10 principals:

- 7 database accounts with write privileges. The 3 read-only accounts are
  listed as excluded.
- 3 IAM principals whose policies reach production data:
  - `svc-reporting-etl` runs SQL on `ledger-prod` through the Data API.
  - `svc-terraform` and `terraform-execution` have `rds:*`, so they can reset
    a master password.

Admin-equivalent principals are left to AC-03.

| Principal | Condition | Attribute |
|---|---|---|
| `ledger-prod/m_haddad` | A developer has UPDATE on the ledger with no entry on the privileged access register | A |
| `ledger-prod/dba_shared` | Shared DBA login with ALL privileges and no owner (it is on the register) | B |
| `svc-reporting-etl` | Service credential with a console password: anyone with the password can sign in (see AC-05 D) | B |
| `recon-prod/postgres`, `recon-prod/app_recon` | `recon-prod` exports PostgreSQL logs, but its default parameter group does not load `pgaudit`, so write statements are not audited | C |

These cases should not be flagged:

- `ledger-prod` loads `pgaudit` with `pgaudit.log = write,ddl,role` and
  exports the log to CloudWatch.
- The Terraform principals can only reach the control plane. A master password
  reset is a CloudTrail event, and SQL run afterwards runs as the master user,
  which is tested as its own item.
- `ReportingExtract` is scoped to `ledger-prod`, so `svc-reporting-etl` is not
  affected by the `recon-prod` logging gap.

### AC-08 Periodic access recertification completeness

AC-08 rebuilds the IAM user and role list as it stood on each listing's extract
date:

1. It starts from current IAM.
2. It removes principals created after the extract date.
3. It adds back principals deleted since, using CloudTrail `CreateUser`,
   `DeleteUser`, `CreateRole` and `DeleteRole` events.

It then compares that list with the review listing in both directions. AC-01
compares listings only with current IAM, so it can't tell when a listing
contains an account that had already been deleted.

| Review | Condition | Attribute | In sample |
|---|---|---|---|
| UAR-FY26-Q4 | `d.whitfield` and `svc-recon-batch` existed on 2026-10-05 but are not on the listing. This is the same gap AC-01 raises as an IPE exception; here it is the finding. | A | Yes |
| UAR-FY26-Q3 | The listing (stated extract 2026-07-06) includes `g.ferreira`, deleted 2026-06-30 | B | Yes |
| UAR-FY26-Q2 | The listing (stated extract 2026-04-06) includes `r.castillo`, deleted 2026-03-04 | B | No: found with `--full-population` |

AC-01 treats `g.ferreira` and `r.castillo` as explained differences because
both employees were terminated and their accounts removed. Only AC-08's
date-aware rebuild shows the listings could not have been produced on the
stated dates.

These cases should not be flagged:

- `ext.vendor-dba` was created on 2026-01-05, the Q1 extract date. It is not on
  the Q1 listing. Listings record only the extract date, not the time, so this
  is reported as a timing difference.
- `legacy-etl-role` was deleted on 2026-10-14, after the Q4 extract, and is
  correctly on the Q4 listing.
- `IPE-AC08-02` matches every principal created since 2025-10-01 to its
  CloudTrail creation event. `ext.vendor-dba`'s event is explained by its later
  deletion.

### AC-09 Security and audit logging

The account has three trails:

- `org-security-trail` is multi-region, records all management events and has
  log file validation on. It is the trail of record.
- `ledger-api-data-events` is a single-region trail that records only data
  events. It is listed but not relied on.
- `eu-sandbox-trail` is homed in eu-west-1. It appears in `ListTrails` but not
  in us-east-1's `DescribeTrails`, which `IPE-AC09-01` explains: a
  multi-region trail would appear there as a shadow trail.

| Attribute | Condition | Result |
|---|---|---|
| A | `p.osei` stopped `org-security-trail` on 2026-03-14 02:10 UTC and restarted it at 09:45 (7h35m with no delivery) | Exception |
| B | Log file validation enabled | Pass |
| C | `kestrel-cloudtrail-logs` is versioned, but MFA delete is off, there is no Object Lock, and the only Deny in the bucket policy is for insecure transport | Exception |
| D | Lifecycle moves logs to Glacier after 90 days and expires them after 2,555 days (policy 365) | Pass |

These cases should not be flagged:

- The bucket policy's `DenyInsecureTransport` statement denies `s3:*`, but only
  under an `aws:SecureTransport` condition, so it does not count as protection
  from deletion.
- `IPE-AC09-03` agrees the trail status's last StopLogging and StartLogging
  times to the CloudTrail events, which shows the event history used for
  attribute A is complete.
- The `PutEventSelectors` change on the data-events trail is listed but does
  not affect the trail of record.

### CM-03 Branch protection and deployment configuration

GitHub enforces two mechanisms side by side, classic branch protection and
rulesets, so CM-03 combines them into the effective protection of each
production branch before testing it. The two demo repositories use one each:

- `ledger-api` has no classic protection (HTTP 404, "Branch not protected").
  Its `main` branch is protected by the repository ruleset `main protection`.
- `recon-service` uses classic branch protection and has no rulesets.

| Branch | Condition | Attribute |
|---|---|---|
| `ledger-api` main | The ruleset requires one approval but does not dismiss approvals when new commits are pushed, and does not require approval of the last push. This is the gap behind CM-02's stale approval on `ledger-api#442`. | A |
| `recon-service` main | Classic protection is not enforced for administrators, and the org audit log shows `protected_branch.policy_override` by `posei-ops` on 2026-06-18 22:41 UTC: the direct push CM-01 and CM-02 flag. | B |

These cases should not be flagged:

- The 404 on `ledger-api`'s classic protection endpoint is evidence that the
  branch relies on the ruleset, not an error, and the ruleset supplies the
  protection.
- Force pushes and deletion are blocked on both branches, and both require
  status checks.
- `IPE-CM03-04` finds no protection or ruleset change in the period. The
  override is a use of a bypass, not a change to the settings, so the settings
  extracted in December stand for the whole period.

### CM-04 Emergency changes

The population comes from the CM-01 change population. It contains every change
that references an Emergency ticket, or that reached `main` without an
approving review, before the merge, from someone other than its author. Direct
pushes are always included. Five changes qualify:

| Change | Basis | Condition | Attribute |
|---|---|---|---|
| `ledger-api#419` | No approval before merge | Hotfix with no review and no ticket: never approved, no reason recorded | A, B |
| `recon-service@37081c0` | Direct push | No ticket: never approved, no reason recorded | A, B |
| `ledger-api#424` | Emergency ticket | CHG-2014 approved 4 business days after deployment (SLA 2) | A |
| `recon-service#139` | Emergency ticket | CHG-2053 has no emergency reason | B |
| `recon-service#136` | Emergency ticket | CHG-2050 approved the next business day, with a reason | None |

These cases should not be flagged:

- `ledger-api#424` and `recon-service#136` were reviewed on GitHub but are
  still included, because of their Emergency tickets.
- `ledger-api#442` (stale approval) and the pull requests whose authors merged
  them had an approval before the merge. They are tested under CM-02, not here.
- `IPE-CM04-02` matches every Emergency ticket to a change. CHG-2061 was
  cancelled before anything was deployed, so it is explained.

### OP-01 Backup monitoring

One backup plan, `finance-prod-daily`, runs `cron(0 5 ? * * *)` with a 60-minute
start window. It covers two selections:

- `finance-databases`: `ledger-prod` and `recon-prod`.
- `finance-exports`: `kestrel-finance-exports`, assigned on 2026-02-02.

The population is every run the schedule made due, so a run that never started
is still an item. The generator computes the seed 20261219 sample, so the
planted conditions sit inside or outside it on purpose.

| Run | Condition | Attribute | In sample |
|---|---|---|---|
| `recon-prod 2025-11-06 05:00` | Snapshot failed (instance in storage optimization), no incident raised | A | Yes |
| `ledger-prod 2026-04-14 05:00` | No backup job started at all, no incident | A | Yes |
| `kestrel-finance-exports 2026-05-07 05:00` | PARTIAL backup (AccessDenied). INC-3094 was raised the same day but resolved 6 days later; the SLA is 2 business days | B | No: found with `--full-population` |

These cases should not be flagged:

- `ledger-prod 2025-10-16 05:00` failed on a KMS grant. INC-3061 was opened
  48 minutes later and resolved the next day, and the next backup succeeded.
  This run is in the sample.
- `kestrel-finance-exports 2026-03-09 05:00` failed and AWS Backup retried it
  35 minutes later within the start window, and the retry completed. This run
  is in the sample.
- The 2026-04-11 on-demand `ledger-prod` backup before the PostgreSQL upgrade
  belongs to no schedule, so it is added to the population.
- `IPE-OP01-01`: three jobs from 2026-12-19 are in the API but not in the
  history, which ends 2026-12-18. They are explained.
- `IPE-OP01-03`: the `CreateBackupSelection` for `finance-exports` on
  2026-02-02 is the assignment the expected runs already start from.

### OP-02 Backup restore testing

The policy requires one restore test per backed-up resource each quarter. The
population is built from the backup plan assignments, so a quarter with no test
is still an item:

- `ledger-prod` and `recon-prod`: all four quarters.
- `kestrel-finance-exports`: assigned on 2026-02-02, so required from Q3.

That makes 10 required tests. Each logged test is agreed to an AWS Backup
restore job, and its recovery point is traced through the OP-01 job history to
a backup of the same resource.

| Required test | Condition | Attribute | In sample |
|---|---|---|---|
| `ledger-prod` 2026-01-01 to 2026-03-31 | No restore test logged | A | Yes |
| `recon-prod` 2026-01-01 to 2026-03-31 | RT-106 is logged as Pass, but the restore job FAILED (insufficient storage) | B | No: found with `--full-population` |
| `ledger-prod` 2025-10-01 to 2025-12-31 | RT-101 was reviewed by the tester | B | No: found with `--full-population` |

These cases should not be flagged:

- `recon-prod` 2025-10-01 to 2025-12-31 is in the sample. RT-104 failed (a
  missing DB parameter group), INC-3112 was raised, and RT-105 passed a week
  later, within the same quarter.
- The 2026-07-22 restore of `kestrel-finance-exports` is an operational
  restore under INC-3118, not a test. `IPE-OP02-02` explains it.
- RT-111 on 2026-11-12 falls after the period and is not in the population.

### OP-03 Job and batch monitoring

Three EventBridge schedule rules start Step Functions state machines:

| Rule | Schedule (UTC) | State machine | Runs in the period |
|---|---|---|---|
| `gl-nightly-close` | 02:30 daily | `gl-nightly-batch` | 365 |
| `ar-invoice-sync` | Every 2 hours, 06:00 to 20:00, Monday to Friday | `ar-invoice-sync` | 2,052 |
| `month-end-accruals` | 04:00 on the 1st, 06:00 from 10 June | `accruals-posting` (created 2026-01-15) | 8 |

The population is 2,426 runs: the 2,425 due under the schedules, plus one ad hoc
re-post of accruals on 2026-04-02. A manual execution within 7 days of a failed
run of the same job is treated as a rerun of that run, not as a new item.

| Run | Condition | Attribute | In sample |
|---|---|---|---|
| `ar-invoice-sync 2025-10-20 12:00` | Failed (SFTP connection reset) with no incident; the next run worked | A | Yes |
| `gl-nightly-close 2026-03-06 02:30` | Failed on a Friday (no FX rates); INC-3101 was resolved the next Wednesday, 3 business days later (SLA 1) | B | No: found with `--full-population` |

These cases should not be flagged:

- `gl-nightly-close 2026-01-10 02:30` (in the sample) failed on the GL API rate
  limit. INC-3071 was raised, and the batch was rerun and the incident resolved
  the same morning.
- `gl-nightly-close 2026-02-21 02:30` (in the sample) never started, because the
  rule's target role lost its permission. INC-3079 names the rule, and the batch
  was run manually within two hours.
- `ar-invoice-sync 2026-06-09 14:00` timed out. INC-3115 was raised, and a rerun
  succeeded 50 minutes later.
- `ar-invoice-sync` was disabled from 2026-08-03 09:12 to 2026-08-07 17:40 for
  the billing platform cutover. CloudTrail shows both changes, so no runs are
  expected in that time. `IPE-OP03-03` explains them; whether the change was
  approved is OP-04.
- The `month-end-accruals` rule was created with its state machine on
  2026-01-15, so runs are expected from February. On 2026-06-10 it was moved
  from 04:00 to 06:00. CloudTrail records both schedules, so OP-03 expects the
  July to September runs at 06:00.
- The target change to `gl-nightly-close` on 2026-04-22 still starts the same
  job, and the 25-minute pause on 2026-09-14 spans no due run. Neither affects
  OP-03.
- `guardduty-findings-to-sns` is an event-pattern rule, not a schedule, and is
  not part of the population.

### OP-04 Job scheduling changes

CloudTrail records 6 changes to the schedule rules in the period. Calls by the
same person on the same rule within 30 minutes count as one change. Tickets are
linked to a rule by the `configuration_item` column of the change ticket
export. The population is below the sample size of 25, so every change is
tested.

| Change | Ticket | Result |
|---|---|---|
| `month-end-accruals` created, 2026-01-15 (PutRule, PutTargets) | CHG-2062, approved the day before | Pass |
| `gl-nightly-close` target input changed to the new FX feed, 2026-04-22 | CHG-2063, approved by `p.osei`, who made the change | B exception |
| `month-end-accruals` moved from 04:00 to 06:00, 2026-06-10 | CHG-2065, raised 2026-06-12 and approved 2026-06-15 | A exception |
| `ar-invoice-sync` disabled, 2026-08-03 | CHG-2066, approved 2026-07-29 | Pass |
| `ar-invoice-sync` enabled, 2026-08-07 | CHG-2066 | Pass |
| `gl-nightly-close` disabled and re-enabled by `r.dubois`, 2026-09-14 14:00 to 14:25 | None | A exception |

CHG-2064 ("Move nightly GL batch to 01:30") was cancelled and never made.
`IPE-OP04-03` explains it.

### OP-05 Incident and problem management

The population is the 51 incidents opened in the period on systems the demo
config classifies as financial. These are `ledger-api`, `recon-service`,
Billing platform, Bank feed, AWS Backup, Step Functions and EventBridge. It
includes the incidents raised for OP-01 to OP-03. Incidents on corporate email,
laptops, the office network and the marketing site are out of scope. Two
cancelled incidents (INC-3077, a duplicate; INC-3109, a false alarm) are
explained in `IPE-OP05-03`. Resolution times are P1 1, P2 3, P3 5 and P4 10
business days, and P1 and P2 incidents need a root cause.

| Incident | Condition | Attribute | In sample |
|---|---|---|---|
| INC-3057 | P1 with no root cause documented | C | Yes |
| INC-3062 | P2 resolved in 6 business days (SLA 3) | B | Yes |
| INC-3063 | P3 still in progress at extraction | B | No: found with `--full-population` |
| INC-3108 | No priority and no assignee | A | No: found with `--full-population` |

### SD-01 New system implementation

The release register (`client/release_register.csv`) lists 9 entries, and
GitHub has 15 releases of `ledger-api` and `recon-service`. The population is
the 6 new systems and major releases that went live in the period:

| Item | What | Condition | Attribute |
|---|---|---|---|
| REL-101 | `ledger-api` 3.0.0, 2025-11-17 | UAT by the Controller, approved by the IT Manager, both before go-live | None |
| REL-102 | Billing platform (new system, no repository), 2026-02-02 | Data converted (MIG-201) and validated before go-live | None |
| REL-103 | `recon-service` 2.0.0, 2026-03-23 | UAT signed off by a Staff Software Engineer, not the business | A |
| REL-104 | `ledger-api` 4.0.0, 2026-06-15 | Ledger conversion (MIG-202) validated three days after go-live | C |
| REL-105 | `recon-service` 3.0.0, 2026-07-20 | Recorded in the register as a minor release; go-live approved two days after go-live | B |
| `ledger-api v5.0.0` | Released on GitHub on 2026-09-08 | No register entry at all | A, B, C |

These entries are not in the population:

- REL-100 (before the period) and REL-108 (after it).
- REL-106, a new system that was cancelled.
- REL-107, a minor release.
- The `v5.1.0-rc.1` pre-release.

`IPE-SD01-02` explains why REL-105 and `ledger-api v5.0.0` were added to the
population.

### SD-02 Data migration and conversion

The migration log (`client/migration_log.csv`) records the client's counts,
control totals and hash totals for each entity. The source and target
extracts it names are in `client/migrations/`, and the tool re-performs every
figure from them (`IPE-SD02-03`). The population is the 3 migrations run in
the period:

| Migration | What | Condition | Attribute |
|---|---|---|---|
| MIG-201 | Billing platform go-live (REL-102): customers, open invoices, price list | Reconciles. 2 invoices with credit balances were rejected and loaded as credit notes, with the reason documented. Signed off by the Controller, not the reconciler, before go-live | None |
| MIG-202 | Ledger 4.0 conversion (REL-104): GL balances, journal history | One GL balance is 1,250.00 lower in the target | B |
| | | Reconciled and signed off by the same person, three days after go-live | C |
| MIG-203 | Bank statement archive load (no release) | 12 of 1,280 lines are missing from the target, so counts, amount total and hash total all fail | A, B |

MIG-200 ran before the period, so it is not in the population. The release
register's two conversions (MIG-201 and MIG-202) are both in the log
(`IPE-SD02-02`).
