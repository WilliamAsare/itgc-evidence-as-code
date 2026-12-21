# Security policy

ITGC Evidence-as-Code reads from production AWS accounts and GitHub
organizations and produces workpapers that auditors rely on. Reports about
anything that could make it change a system, leak credentials or client data,
or let evidence be altered without detection are very welcome.

## Supported versions

Security fixes go into the latest release only. Upgrade to the
[latest release](https://github.com/WilliamAsare/itgc-evidence-as-code/releases/latest)
before reporting, if you can.

| Version | Supported |
|---|---|
| Latest 1.0.x release | Yes |
| Earlier releases | No |

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a vulnerability.**

Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/WilliamAsare/itgc-evidence-as-code/security/advisories/new)
(the Security tab, then "Report a vulnerability"). Only the maintainer can see
the report.

Please include:
- the version (it's in `run_manifest.json`, under `tool`);
- what an attacker could do, and what they need (for example, control of an
  IAM user name, a pull request title, or a client-provided report);
- steps or a minimal input that reproduces it, using the demo data or made-up
  values.

Do not send real client evidence, credentials, account IDs or tokens. If they
are part of the problem, describe them instead.

The maintainer will acknowledge the report, keep you updated while it is
investigated, and credit you in the advisory and release notes unless you
prefer otherwise. Once a fix is released, a GitHub security advisory describes
the issue and the fixed version.

## In scope

- **Any way the tool can make a write call.** The tool must be read-only:
  AWS calls are limited to `List*`, `Get*` and `Describe*` operations, and
  GitHub and Jira calls to `GET`.
- **Credential or secret exposure.** For example, AWS, GitHub or Jira credentials
  ending up in evidence files, workpapers, the run manifest or logs.
- **Evidence integrity.** Changing evidence, a workpaper input or the run
  manifest after a run without `itgc verify` failing. Or getting data into a
  run that bypasses the evidence store's hashing.
- **Malicious input from the systems or reports being audited.** For example,
  a crafted user name, pull request title, ticket or CSV value that:
  - injects formulas into a workpaper;
  - reads or writes files outside the run or client folders;
  - runs code;
  - changes a conclusion without leaving a trace.
- **Unsafe parsing** of configuration, YAML, CSV or framework mapping files.
- **Vulnerable dependencies** that are actually reachable through the tool.

## Out of scope

- Findings about the systems being audited. That is the tool's purpose, not
  a vulnerability in it.
- Planted exceptions in the synthetic demo data.
- Vulnerable dependency versions with no reachable impact. Dependabot already
  tracks these.
- Problems that need an attacker who can already change the tool's code, its
  configuration file, or the machine it runs on.

## How the tool protects itself

- **Read-only by construction.**
  - AWS clients are wrapped by a guard that refuses any operation outside
    `List*`, `Get*` and `Describe*` before the request is sent.
  - The GitHub and Jira transports refuse anything but `GET`.
  - Tests check all three.
- **No stored credentials.** AWS, GitHub and Jira credentials come only from
  environment variables or profiles, and are never written to evidence or
  outputs.
- **Evidence integrity.**
  - Raw evidence is saved byte for byte with SHA-256 hashes, in
    `evidence/SHA256SUMS`, which can be checked with `sha256sum`.
  - The run manifest has its own hash.
  - Evidence is frozen before testing starts.
  - `itgc verify` recomputes every hash.
- **Contained file access.** Evidence paths cannot leave the run folder, and
  migration extract files cannot leave the client folder.
- **Safe parsing.** YAML is loaded with `yaml.safe_load`, and client reports
  are validated against strict schemas.
- **No formulas from data.** Workpaper text that a spreadsheet could read as a
  formula (starting with `=`, `+`, `-`, `@`, a tab or a carriage return) is
  stored as literal text.
- **Dependency monitoring.** Dependabot alerts and security-fix PRs are on,
  as are GitHub secret scanning and push protection.
