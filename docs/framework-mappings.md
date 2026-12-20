# Framework mappings

Each control in the catalog is mapped to COBIT 2019 management practices and to
NIST SP 800-53 Rev. 5 controls. The mappings are kept in data files:

- `src/itgc/data/frameworks/cobit2019.yaml`: COBIT 2019 Framework: Governance and Management Objectives (ISACA, 2018)
- `src/itgc/data/frameworks/nist_sp800_53r5.yaml`: NIST SP 800-53 Rev. 5, Security and Privacy Controls for Information Systems and Organizations

**Coverage** is *Direct* when the framework item's purpose is what the control tests,
and *Partial* when the control covers only part of it. A rationale for every link is
in the data files, in each workpaper's Summary tab, and in the roll-up.

SP 800-53 has no control dedicated to batch job monitoring (OP-03) or to data migration
reconciliation (SD-02), so those controls map only partially.

COBIT practice titles follow ISACA's *Governance and Management Objectives* (2018).
Agree them to your licensed copy before using them in a deliverable.

## Adding a framework

Write a file in the same format (framework, short_name, publisher, version, reference,
level, catalog, mappings) and list it in the run config:

```yaml
framework_mappings:
  - frameworks/iso27001_2022.yaml
```

The loader rejects references that are not in the file's catalog, duplicate references,
and a framework name that is already loaded. `itgc mappings --config itgc.yaml` shows
the result and lists any control the new file does not map.

## Matrix

| Control | Title | COBIT 2019 | NIST SP 800-53 Rev. 5 |
|---|---|---|---|
| AC-01 | User access review | DSS05.04 Manage user identity and logical access<br>DSS06.03 Manage roles, responsibilities, access privileges and levels of authority | AC-2 Account Management<br>AC-6(7) Review of User Privileges |
| AC-02 | Terminated user access removal | DSS05.04 Manage user identity and logical access | PS-4 Personnel Termination<br>AC-2(3) Disable Accounts |
| AC-03 | Privileged access | DSS05.04 Manage user identity and logical access<br>DSS06.03 Manage roles, responsibilities, access privileges and levels of authority *(partial)* | AC-6(5) Privileged Accounts<br>AC-2(7) Privileged User Accounts *(partial)*<br>IA-2(1) Multi-factor Authentication to Privileged Accounts |
| AC-04 | New user provisioning | DSS05.04 Manage user identity and logical access<br>DSS06.03 Manage roles, responsibilities, access privileges and levels of authority *(partial)* | AC-2 Account Management<br>AC-6 Least Privilege *(partial)* |
| AC-05 | Service and generic accounts | DSS05.04 Manage user identity and logical access | AC-2(9) Restrictions on Use of Shared and Group Accounts<br>IA-5 Authenticator Management<br>IA-9 Service Identification and Authentication *(partial)* |
| AC-06 | Authentication configuration | DSS05.04 Manage user identity and logical access | IA-5(1) Password-based Authentication<br>IA-2(1) Multi-factor Authentication to Privileged Accounts *(partial)*<br>IA-2(2) Multi-factor Authentication to Non-privileged Accounts *(partial)* |
| AC-07 | Privileged database access | DSS05.04 Manage user identity and logical access<br>DSS06.03 Manage roles, responsibilities, access privileges and levels of authority *(partial)* | AC-6(5) Privileged Accounts<br>AC-2(9) Restrictions on Use of Shared and Group Accounts *(partial)*<br>AU-12 Audit Record Generation *(partial)* |
| AC-08 | Periodic access recertification completeness | DSS05.04 Manage user identity and logical access *(partial)* | AC-2 Account Management *(partial)*<br>AC-6(7) Review of User Privileges *(partial)* |
| AC-09 | Security and audit logging | DSS05.07 Manage vulnerabilities and monitor the infrastructure for security-related events | AU-2 Event Logging<br>AU-12 Audit Record Generation<br>AU-9 Protection of Audit Information<br>AU-9(3) Cryptographic Protection *(partial)*<br>AU-11 Audit Record Retention |
| CM-01 | Change authorization and testing | BAI06.01 Evaluate, prioritize and authorize change requests<br>BAI06.04 Close and document the changes *(partial)* | CM-3 Configuration Change Control<br>CM-3(2) Testing, Validation, and Documentation of Changes |
| CM-02 | Segregation of duties in change management | BAI06.01 Evaluate, prioritize and authorize change requests<br>DSS06.03 Manage roles, responsibilities, access privileges and levels of authority *(partial)* | AC-5 Separation of Duties<br>CM-5(4) Dual Authorization *(partial)* |
| CM-03 | Branch protection and deployment configuration | BAI06.01 Evaluate, prioritize and authorize change requests *(partial)*<br>BAI10.02 Establish and maintain a configuration repository and baseline *(partial)* | CM-5 Access Restrictions for Change<br>CM-6 Configuration Settings *(partial)*<br>CM-5(4) Dual Authorization *(partial)* |
| CM-04 | Emergency changes | BAI06.02 Manage emergency changes | CM-3 Configuration Change Control |
| OP-01 | Backup monitoring | DSS04.07 Manage backup arrangements | CP-9 System Backup |
| OP-02 | Backup restore testing | DSS04.07 Manage backup arrangements<br>DSS04.04 Exercise, test and review the business continuity plan (BCP) and disaster response plan (DRP) *(partial)* | CP-9(1) Testing for Reliability and Integrity<br>CP-4 Contingency Plan Testing *(partial)*<br>CP-10 System Recovery and Reconstitution *(partial)* |
| OP-03 | Job and batch monitoring | DSS01.01 Perform operational procedures<br>DSS01.03 Monitor I&T infrastructure *(partial)* | SI-4 System Monitoring *(partial)*<br>IR-4 Incident Handling *(partial)* |
| OP-04 | Job scheduling changes | DSS01.01 Perform operational procedures<br>BAI06.01 Evaluate, prioritize and authorize change requests *(partial)* | CM-3 Configuration Change Control<br>AC-5 Separation of Duties *(partial)* |
| OP-05 | Incident and problem management | DSS02.02 Record, classify and prioritize requests and incidents<br>DSS02.05 Resolve and recover from incidents<br>DSS03.02 Investigate and diagnose problems *(partial)* | IR-4 Incident Handling<br>IR-5 Incident Monitoring |
| SD-01 | New system implementation | BAI07.05 Perform acceptance tests<br>BAI07.06 Promote to production and manage releases<br>BAI07.02 Plan business process, system and data conversion *(partial)* | SA-3 System Development Life Cycle<br>SA-11 Developer Testing and Evaluation *(partial)*<br>CM-3 Configuration Change Control *(partial)* |
| SD-02 | Data migration and conversion | BAI07.02 Plan business process, system and data conversion<br>BAI07.05 Perform acceptance tests *(partial)* | SI-7 Software, Firmware, and Information Integrity *(partial)*<br>SI-10 Information Input Validation *(partial)*<br>SA-3 System Development Life Cycle *(partial)* |
