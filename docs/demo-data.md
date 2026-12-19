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
| CM-01 | `20261219:CM-01` | built with CM-01 | to be confirmed | must include at least one planted CM-01 exception |

The AC-01 sample deliberately leaves the Q2 exceptions out, so the demo also
shows what `--full-population` adds. If the CM-01 requirement forces a
different seed, AC-01's sample will change, and this table and the golden test
will be updated in the same commit.

## Population sizes

| Dataset | Records |
|---|---:|
| IAM users (`ListUsers`) | 42 (34 human, 8 service under `/service/`) |
| IAM roles (`ListRoles`) | 18 (13 in scope, 5 service-linked excluded) |
| Credential report | 43 (42 users + `<root_account>`) |
| HR roster | 60 employees, 9 terminated in the period |
| Identity correlation register | 43 rows |
| Access reviews | 4 quarterly campaigns, 220 line items |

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

### Planted now for later controls (not tested in AC-01)

| Control | Condition |
|---|---|
| AC-02 | `t.nguyen` terminated 2026-05-15, console and access key still active, key used 2026-11-30; `r.castillo` removed 3 business days late; `o.adeyemi` never had an account (N/A handling) |
| AC-03 | `p.osei` in Admins without MFA; `r.dubois` admin-equivalent through inline `ops-break-glass-temp` (`Action:*`, `Resource:*`); root console used 2026-07-22 |
| AC-05 | `svc-legacy-ftp` access key last rotated 2026-07-28 (144 days at capture) |
