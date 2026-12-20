"""Deterministic generator for the bundled synthetic demo data.

Run:  python scripts/generate_demo_data.py

Output is committed under src/itgc/data/demo/ and is byte-stable: running the
generator twice produces identical files (and therefore identical SHA-256
hashes). No randomness is used; every record is derived from the tables below.

The entity, Kestrel Ledger, Inc., and every person in it are fictional.
The planted exceptions are documented in docs/demo-data.md and asserted by
tests/test_demo_end_to_end.py.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any

import yaml

from itgc.ipe.evidence_store import json_bytes

OUT = Path(__file__).resolve().parents[1] / "src" / "itgc" / "data" / "demo"
ACCOUNT = "210987654321"
DOMAIN = "kestrelledger.example"
CAPTURED_AT = datetime(2026, 12, 19, 15, 30, 14, tzinfo=UTC)
CR_GENERATED = datetime(2026, 12, 19, 15, 29, 58, tzinfo=UTC)
CALLER = f"arn:aws:sts::{ACCOUNT}:assumed-role/ITGC-Audit-ReadOnly/itgc-evidence"

AWS = "arn:aws:iam::aws:policy/"
CUST = f"arn:aws:iam::{ACCOUNT}:policy/"


def ts(y: int, m: int, d: int, h: int = 9, mi: int = 0, s: int = 0) -> datetime:
    return datetime(y, m, d, h, mi, s, tzinfo=UTC)


def iam_id(prefix: str, name: str) -> str:
    return prefix + hashlib.sha256(name.encode()).hexdigest()[:17].upper()


def email(username_or_first: str, last: str | None = None) -> str:
    if last is None:
        return f"{username_or_first}@{DOMAIN}"
    return f"{username_or_first.lower()}.{last.lower()}@{DOMAIN}"


# ---------------------------------------------------------------------------
# Policies
# ---------------------------------------------------------------------------

ALLOW_ALL = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}


def _allow(actions: list[str], resource: str = "*") -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": resource}],
    }


MANAGED_POLICIES: dict[str, tuple[str, dict[str, Any]]] = {
    AWS + "AdministratorAccess": ("AdministratorAccess", ALLOW_ALL),
    AWS + "SecurityAudit": ("SecurityAudit", _allow(["iam:Get*", "iam:List*", "cloudtrail:Describe*", "config:Describe*"])),
    AWS + "ReadOnlyAccess": ("ReadOnlyAccess", _allow(["*:Describe*", "*:Get*", "*:List*"])),
    AWS + "service-role/AWSBackupServiceRolePolicyForBackup": (
        "AWSBackupServiceRolePolicyForBackup", _allow(["backup:*", "rds:CreateDBSnapshot", "ec2:CreateSnapshot"])),
    AWS + "service-role/AWSLambdaBasicExecutionRole": (
        "AWSLambdaBasicExecutionRole", _allow(["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"])),
    AWS + "service-role/AmazonECSTaskExecutionRolePolicy": (
        "AmazonECSTaskExecutionRolePolicy", _allow(["ecr:GetAuthorizationToken", "ecr:BatchGetImage", "logs:PutLogEvents"])),
    CUST + "EngineeringDeveloper": (
        "EngineeringDeveloper", _allow(["ecs:Describe*", "ecs:List*", "logs:Get*", "logs:FilterLogEvents", "s3:GetObject", "s3:ListBucket"])),
    CUST + "DataPlatformAccess": (
        "DataPlatformAccess", _allow(["glue:*", "athena:*", "s3:GetObject", "s3:PutObject", "s3:ListBucket"], "arn:aws:s3:::kestrel-datalake*")),
    CUST + "FinanceReportingReadOnly": (
        "FinanceReportingReadOnly", _allow(["quicksight:Describe*", "quicksight:List*", "s3:GetObject"], "arn:aws:s3:::kestrel-finance-reports*")),
    CUST + "ITSupportOperations": (
        "ITSupportOperations", _allow(["ec2:Describe*", "ec2:StartInstances", "ec2:StopInstances", "ssm:StartSession"])),
    CUST + "ReconBatchRuntime": (
        "ReconBatchRuntime", _allow(["s3:GetObject", "s3:PutObject", "sqs:SendMessage"], "arn:aws:s3:::kestrel-recon*")),
    CUST + "CIDeployPipeline": ("CIDeployPipeline", _allow(["ecs:UpdateService", "ecr:PutImage", "iam:PassRole"])),
    CUST + "BackupAgent": ("BackupAgent", _allow(["backup:StartBackupJob", "backup:Describe*"])),
    CUST + "ReportingExtract": ("ReportingExtract", {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["rds-data:ExecuteStatement"],
         "Resource": f"arn:aws:rds:us-east-1:{ACCOUNT}:db:ledger-prod"},
        {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": "*"}]}),
    CUST + "MonitoringRead": ("MonitoringRead", _allow(["cloudwatch:Get*", "cloudwatch:List*"])),
    CUST + "LegacyFtpDrop": ("LegacyFtpDrop", _allow(["s3:PutObject"], "arn:aws:s3:::kestrel-ftp-drop/*")),
    CUST + "TerraformPlanApply": ("TerraformPlanApply", _allow(["ec2:*", "ecs:*", "rds:*", "s3:*", "iam:PassRole"])),
    CUST + "DatadogIntegration": ("DatadogIntegration", _allow(["cloudwatch:Get*", "tag:GetResources"])),
    CUST + "GlueReporting": ("GlueReporting", _allow(["glue:StartJobRun", "glue:Get*"])),
    CUST + "QuickSightFinance": ("QuickSightFinance", _allow(["quicksight:*"])),
}

GROUPS: dict[str, list[str]] = {
    "Admins": [AWS + "AdministratorAccess"],
    "Engineering": [CUST + "EngineeringDeveloper"],
    "DataEngineering": [CUST + "DataPlatformAccess"],
    "FinanceReporting": [CUST + "FinanceReportingReadOnly"],
    "SecurityAudit": [AWS + "SecurityAudit"],
    "ITSupport": [CUST + "ITSupportOperations"],
}
GROUP_CREATED = ts(2019, 4, 2, 10)

# ---------------------------------------------------------------------------
# People
# ---------------------------------------------------------------------------


@dataclass
class Person:
    first: str
    last: str
    dept: str
    title: str
    hire: date
    iam: str | None = None
    iam_created: datetime | None = None
    groups: list[str] = field(default_factory=list)
    inline: dict[str, Any] = field(default_factory=dict)
    mfa: bool = True
    key: tuple[datetime, datetime | None] | None = None  # (last_rotated, last_used)
    password_last_used: datetime | None = None
    term: date | None = None
    iam_deleted: date | None = None
    github: str | None = None
    manager: str | None = None  # iam-style handle of the manager, resolved to emp_id
    emp_id: str = ""

    @property
    def email(self) -> str:
        return email(self.first, self.last)

    @property
    def handle(self) -> str:
        return f"{self.first[0].lower()}.{self.last.lower()}"


P = Person
# Named people that carry planted conditions or key roles.
PEOPLE: list[Person] = [
    P("Priya", "Raman", "Finance", "Chief Financial Officer", date(2019, 2, 4),
      iam="p.raman", iam_created=ts(2019, 3, 11, 14), groups=["FinanceReporting"],
      password_last_used=ts(2026, 12, 15, 17, 2)),
    P("Marcus", "Okafor", "IT", "IT Manager", date(2019, 3, 1),
      iam="m.okafor", iam_created=ts(2019, 3, 5, 10, 12), groups=["Admins"],
      password_last_used=ts(2026, 12, 18, 8, 41), manager="p.raman"),
    P("Lena", "Fischer", "Security", "Security Lead", date(2020, 6, 15),
      iam="l.fischer", iam_created=ts(2020, 6, 15, 13, 3), groups=["Admins", "SecurityAudit"],
      password_last_used=ts(2026, 12, 17, 11, 20), manager="m.okafor", github="lfischer-kl"),
    # AC-03 (Phase 1): admin-equivalent user without MFA.
    P("Patrick", "Osei", "IT", "Cloud Platform Engineer", date(2021, 9, 7),
      iam="p.osei", iam_created=ts(2021, 9, 8, 9, 30), groups=["Admins"], mfa=False,
      password_last_used=ts(2026, 12, 16, 14, 55), manager="m.okafor", github="posei-ops"),
    # AC-03 (Phase 1): admin-equivalent via inline Action:* Resource:* policy.
    P("Remy", "Dubois", "IT", "Site Reliability Engineer", date(2022, 1, 10),
      iam="r.dubois", iam_created=ts(2022, 1, 10, 15, 47), groups=["Engineering"],
      inline={"ops-break-glass-temp": ALLOW_ALL},
      key=(ts(2026, 10, 2, 12), ts(2026, 12, 18, 22, 4)),
      password_last_used=ts(2026, 12, 18, 9, 12), manager="m.okafor", github="rdubois"),
    # AC-01: new hire whose account is missing from the Q4 review listing.
    P("Dana", "Whitfield", "Data", "Senior Data Engineer", date(2026, 8, 3),
      iam="d.whitfield", iam_created=ts(2026, 8, 3, 16, 21), groups=["DataEngineering"],
      password_last_used=ts(2026, 12, 18, 15, 3), manager="q.zhang", github="dwhitfield-data"),
    # AC-01 + AC-02: terminated 2026-05-15, never removed; revoke decisions not actioned.
    P("Thanh", "Nguyen", "Engineering", "Software Engineer", date(2021, 4, 12),
      iam="t.nguyen", iam_created=ts(2021, 4, 12, 11, 8), groups=["Engineering"],
      key=(ts(2026, 3, 9, 10), ts(2026, 11, 30, 2, 17)),
      password_last_used=ts(2026, 5, 14, 16, 40), term=date(2026, 5, 15),
      manager="w.chen", github="tnguyen-dev"),
    P("Nikhil", "Patel", "Engineering", "Software Engineer", date(2026, 2, 9),
      iam="n.patel", iam_created=ts(2026, 2, 9, 14, 2), groups=["Engineering"],
      password_last_used=ts(2026, 12, 17, 10, 5), manager="w.chen", github="npatel-kl"),
    P("Emma", "Morrison", "Finance", "Financial Analyst", date(2026, 5, 18),
      iam="e.morrison", iam_created=ts(2026, 5, 18, 13, 30), groups=["FinanceReporting"],
      password_last_used=ts(2026, 12, 11, 16, 0), manager="g.lee"),
    P("Yuki", "Tanaka", "Engineering", "Software Engineer", date(2026, 11, 2),
      iam="y.tanaka", iam_created=ts(2026, 11, 2, 15, 15), groups=["Engineering"],
      password_last_used=ts(2026, 12, 18, 13, 44), manager="w.chen", github="ytanaka-kl"),
    # Terminated in the period, account removed (dates drive AC-01 explanations and AC-02).
    P("Rosa", "Castillo", "Finance", "Accountant", date(2020, 2, 3),
      iam="r.castillo", iam_created=ts(2020, 2, 3, 10), groups=["FinanceReporting"],
      term=date(2026, 2, 27), iam_deleted=date(2026, 3, 4), manager="g.lee"),
    P("Brian", "Holt", "Engineering", "Software Engineer", date(2022, 7, 11),
      iam="b.holt", iam_created=ts(2022, 7, 11, 9), groups=["Engineering"],
      term=date(2026, 8, 14), iam_deleted=date(2026, 8, 17), manager="w.chen", github="bholt"),
    P("Samuel", "Mensah", "Data", "Data Analyst", date(2021, 1, 18),
      iam="s.mensah", iam_created=ts(2021, 1, 18, 9), groups=["DataEngineering"],
      term=date(2025, 11, 7), iam_deleted=date(2025, 11, 7), manager="q.zhang"),
    P("Anna", "Kowalski", "Engineering", "QA Engineer", date(2022, 3, 7),
      iam="a.kowalski", iam_created=ts(2022, 3, 7, 9), groups=["Engineering"],
      term=date(2026, 1, 16), iam_deleted=date(2026, 1, 16), manager="w.chen", github="akowalski"),
    P("Gabriel", "Ferreira", "IT", "IT Support Specialist", date(2023, 5, 1),
      iam="g.ferreira", iam_created=ts(2023, 5, 1, 9), groups=["ITSupport"],
      term=date(2026, 6, 30), iam_deleted=date(2026, 6, 30), manager="m.okafor"),
    P("Henrik", "Lindqvist", "Engineering", "Senior Software Engineer", date(2020, 10, 5),
      iam="h.lindqvist", iam_created=ts(2020, 10, 5, 9), groups=["Engineering"],
      term=date(2026, 9, 11), iam_deleted=date(2026, 9, 14), manager="w.chen", github="hlindqvist"),
    P("Olu", "Adeyemi", "Sales", "Account Executive", date(2024, 1, 8),
      term=date(2026, 3, 20), manager="v.marsh"),
    P("Clara", "Duarte", "Data", "Data Engineer", date(2023, 2, 13),
      iam="c.duarte", iam_created=ts(2023, 2, 13, 9), groups=["DataEngineering"],
      term=date(2026, 4, 24), iam_deleted=date(2026, 4, 24), manager="q.zhang", github="cduarte"),
    # Still employed; AWS access revoked through the access review.
    P("Kieran", "Brennan", "Support", "Customer Support Lead", date(2021, 6, 1),
      iam="k.brennan", iam_created=ts(2021, 6, 1, 9), groups=["ITSupport"],
      iam_deleted=date(2026, 1, 13), manager="v.marsh"),
    P("Javier", "Alvarez", "Sales", "Sales Operations Analyst", date(2020, 9, 14),
      iam="j.alvarez", iam_created=ts(2020, 9, 14, 9), groups=["FinanceReporting"],
      iam_deleted=date(2026, 5, 11), manager="v.marsh"),
]

# Filler: current IAM users with no planted condition.
FILLER_IAM = [
    ("Avery", "Brooks", "Engineering", "Software Engineer", "Engineering", "abrooks-kl"),
    ("Ben", "Choi", "Engineering", "Software Engineer", "Engineering", "bchoi"),
    ("Carla", "Ward", "Engineering", "Senior Software Engineer", "Engineering", "cward-kl"),
    ("Daniel", "Ibrahim", "Engineering", "Software Engineer", "Engineering", "dibrahim"),
    ("Elena", "Santos", "Data", "Data Engineer", "DataEngineering", "esantos-data"),
    ("Felix", "Nakamura", "Engineering", "Software Engineer", "Engineering", "fnakamura"),
    ("Grace", "Lee", "Finance", "Controller", "FinanceReporting", None),
    ("Hannah", "Kim", "Finance", "Senior Accountant", "FinanceReporting", None),
    ("Ivan", "Rossi", "Engineering", "Software Engineer", "Engineering", "irossi"),
    ("Julia", "Murphy", "Data", "Analytics Engineer", "DataEngineering", "jmurphy-kl"),
    ("Kevin", "Walsh", "Engineering", "Software Engineer", "Engineering", "kwalsh-dev"),
    ("Lucie", "Moreau", "Security", "Security Analyst", "SecurityAudit", "lmoreau-sec"),
    ("Maya", "Haddad", "Engineering", "Staff Software Engineer", "Engineering", "mhaddad"),
    ("Nils", "Berg", "Engineering", "Software Engineer", "Engineering", "nberg-kl"),
    ("Oscar", "Reyes", "IT", "Systems Administrator", "Admins", None),
    ("Paula", "Silva", "Finance", "Payroll Specialist", "FinanceReporting", None),
    ("Qing", "Zhang", "Data", "Data Engineering Manager", "DataEngineering", "qzhang-data"),
    ("Rahul", "Khan", "Engineering", "Software Engineer", "Engineering", "rkhan-kl"),
    ("Sofia", "Novak", "Engineering", "Software Engineer", "Engineering", "snovak"),
    ("Tom", "Baker", "IT", "IT Support Specialist", "ITSupport", None),
    ("Uche", "Eze", "Engineering", "Software Engineer", "Engineering", "ueze-kl"),
    ("Vera", "Horvat", "Finance", "Revenue Accountant", "FinanceReporting", None),
    ("Wei", "Chen", "Engineering", "Director of Engineering", "Engineering", "wchen-kl"),
    ("Ximena", "Ortiz", "Data", "Data Analyst", "DataEngineering", None),
]

# Filler: employees with no AWS access.
FILLER_OTHER = [
    ("Victor", "Marsh", "Sales", "VP Sales"),
    ("Amara", "Obi", "Sales", "Account Executive"),
    ("Liam", "Doyle", "Sales", "Sales Development Rep"),
    ("Sara", "Lindgren", "Marketing", "Marketing Manager"),
    ("Mateo", "Cruz", "Marketing", "Content Specialist"),
    ("Noor", "Hassan", "HR", "HR Director"),
    ("Ella", "Grant", "HR", "HR Generalist"),
    ("Tariq", "Aziz", "Legal", "General Counsel"),
    ("Ruth", "Klein", "Legal", "Paralegal"),
    ("Owen", "Price", "Support", "Support Specialist"),
    ("Mei", "Lin", "Support", "Support Specialist"),
    ("Jonas", "Weber", "Operations", "Operations Manager"),
    ("Chloe", "Martin", "Operations", "Office Manager"),
    ("Isaac", "Boateng", "Finance", "AP Specialist"),
    ("Zoe", "Fraser", "Executive", "Chief Executive Officer"),
    ("Andre", "Lopes", "Sales", "Account Executive"),
]

MANAGERS = {"Engineering": "w.chen", "Data": "q.zhang", "Finance": "g.lee", "IT": "m.okafor",
            "Security": "l.fischer", "Sales": "v.marsh", "Marketing": "z.fraser",
            "HR": "n.hassan", "Legal": "z.fraser", "Support": "v.marsh",
            "Operations": "z.fraser", "Executive": None}


def build_people() -> list[Person]:
    people = list(PEOPLE)
    for i, (first, last, dept, title, group, gh) in enumerate(FILLER_IAM):
        created = ts(2019 + i % 5, 1 + (i * 5) % 12, 2 + (i * 7) % 25, 9 + i % 8, (i * 13) % 60)
        key = None
        if dept == "Engineering" and i % 3 == 0:
            key = (CAPTURED_AT - timedelta(days=20 + i), CAPTURED_AT - timedelta(days=1, hours=i))
        mgr = MANAGERS[dept]
        p = P(first, last, dept, title, created.date(), iam=f"{first[0].lower()}.{last.lower()}",
              iam_created=created, groups=[group], key=key,
              password_last_used=CAPTURED_AT - timedelta(days=1 + i % 9, hours=i),
              github=gh, manager=mgr if mgr != f"{first[0].lower()}.{last.lower()}" else "z.fraser")
        if p.handle == "q.zhang" or p.handle == "g.lee" or p.handle == "w.chen":
            p.manager = "z.fraser" if p.handle != "g.lee" else "p.raman"
        people.append(p)
    for i, (first, last, dept, title) in enumerate(FILLER_OTHER):
        p = P(first, last, dept, title, date(2019 + i % 6, 1 + (i * 3) % 12, 1 + (i * 5) % 27),
              manager=MANAGERS[dept])
        if p.handle == "z.fraser":
            p.manager = None
        people.append(p)
    people.sort(key=lambda p: (p.hire, p.last))
    for n, p in enumerate(people, start=1001):
        p.emp_id = f"E{n}"
    return people


# ---------------------------------------------------------------------------
# Service users and roles
# ---------------------------------------------------------------------------


@dataclass
class ServiceUser:
    name: str
    created: datetime
    policy: str
    owner: str  # handle
    key_rotated: datetime
    key_used: datetime | None
    owner_tag: str | None = ""  # "" = tag the owner; None = no owner tag
    console_last_used: datetime | None = None  # console password enabled if set
    key2: tuple[datetime, datetime | None] | None = None  # (rotated, last used)


SERVICE_USERS = [
    # AC-01: created 2026-09-15, missing from the Q4 review listing.
    ServiceUser("svc-recon-batch", ts(2026, 9, 15, 18, 2), "ReconBatchRuntime", "q.zhang",
                ts(2026, 11, 30, 9), ts(2026, 12, 19, 6, 0)),
    ServiceUser("svc-ci-deploy", ts(2021, 2, 1, 12), "CIDeployPipeline", "w.chen",
                ts(2026, 11, 3, 9), ts(2026, 12, 19, 14, 2)),
    # AC-05 attribute C: second key created 2026-10-12, active, never used (68 days).
    ServiceUser("svc-backup-agent", ts(2020, 8, 19, 12), "BackupAgent", "o.reyes",
                ts(2026, 10, 20, 9), ts(2026, 12, 19, 3, 0), key2=(ts(2026, 10, 12, 10), None)),
    # AC-05 attribute D: console password enabled and used on a service account.
    ServiceUser("svc-reporting-etl", ts(2022, 4, 4, 12), "ReportingExtract", "q.zhang",
                ts(2026, 11, 14, 9), ts(2026, 12, 19, 5, 30),
                console_last_used=ts(2026, 11, 20, 22, 14)),
    # AC-05 attribute A: owner tag still names an employee who left on 2026-09-11.
    ServiceUser("svc-monitoring", ts(2021, 11, 9, 12), "MonitoringRead", "l.fischer",
                ts(2026, 12, 1, 9), ts(2026, 12, 19, 15, 0), owner_tag="h.lindqvist"),
    # AC-05 (Phase 2): access key last rotated 2026-07-28, 144 days at capture.
    ServiceUser("svc-legacy-ftp", ts(2019, 6, 3, 12), "LegacyFtpDrop", "o.reyes",
                ts(2026, 7, 28, 9), ts(2026, 12, 2, 1, 0)),
    ServiceUser("svc-terraform", ts(2022, 9, 26, 12), "TerraformPlanApply", "w.chen",
                ts(2026, 10, 30, 9), ts(2026, 12, 18, 20, 11)),
    # AC-05 attribute A: no owner tag.
    ServiceUser("svc-datadog-int", ts(2023, 3, 14, 12), "DatadogIntegration", "l.fischer",
                ts(2026, 11, 21, 9), ts(2026, 12, 19, 15, 25), owner_tag=None),
]


@dataclass
class Role:
    name: str
    created: datetime
    policies: list[str]
    owner: str | None
    principal: dict[str, Any]
    description: str = ""
    path: str = "/"
    deleted: date | None = None
    require_mfa: bool = False

    @property
    def service_linked(self) -> bool:
        return self.path.startswith("/aws-service-role/")


def _trust_service(svc: str) -> dict[str, Any]:
    return {"Service": svc}


def _trust_account() -> dict[str, Any]:
    return {"AWS": f"arn:aws:iam::{ACCOUNT}:root"}


ROLES = [
    Role("OrganizationAccountAccessRole", ts(2019, 3, 4, 16, 5), [AWS + "AdministratorAccess"],
         "l.fischer", {"AWS": "arn:aws:iam::100000000001:root"},
         "Cross-account admin from the management account", require_mfa=True),
    Role("break-glass-admin", ts(2020, 1, 20, 12), [AWS + "AdministratorAccess"], "l.fischer",
         _trust_account(), "Emergency administrative access; use requires a ticket",
         require_mfa=True),
    Role("ci-deploy-role", ts(2021, 2, 1, 12, 30), [CUST + "CIDeployPipeline"], "w.chen",
         _trust_service("codebuild.amazonaws.com")),
    Role("ledger-api-ecs-task", ts(2021, 5, 17, 12), [AWS + "service-role/AmazonECSTaskExecutionRolePolicy"],
         "w.chen", _trust_service("ecs-tasks.amazonaws.com")),
    Role("recon-lambda-exec", ts(2022, 2, 8, 12), [AWS + "service-role/AWSLambdaBasicExecutionRole",
                                                    CUST + "ReconBatchRuntime"],
         "q.zhang", _trust_service("lambda.amazonaws.com")),
    Role("backup-service-role", ts(2020, 8, 19, 12, 30),
         [AWS + "service-role/AWSBackupServiceRolePolicyForBackup"], "o.reyes",
         _trust_service("backup.amazonaws.com")),
    Role("reporting-glue-role", ts(2022, 4, 4, 12, 30), [CUST + "GlueReporting"], "q.zhang",
         _trust_service("glue.amazonaws.com")),
    Role("data-lake-reader", ts(2022, 6, 13, 12), [CUST + "DataPlatformAccess"], "q.zhang",
         _trust_account()),
    Role("terraform-execution", ts(2022, 9, 26, 12, 30), [CUST + "TerraformPlanApply"], "w.chen",
         _trust_account()),
    Role("monitoring-readonly", ts(2021, 11, 9, 12, 30), [CUST + "MonitoringRead"], "l.fischer",
         _trust_account()),
    Role("finance-quicksight", ts(2023, 1, 9, 12), [CUST + "QuickSightFinance"], "g.lee",
         _trust_service("quicksight.amazonaws.com")),
    Role("sso-readonly", ts(2023, 8, 21, 12), [AWS + "ReadOnlyAccess"], "l.fischer",
         {"Federated": f"arn:aws:iam::{ACCOUNT}:saml-provider/KestrelSSO"}),
    # Revoked through the Q4 review; deleted 2026-10-14.
    Role("legacy-etl-role", ts(2020, 3, 2, 12), [CUST + "ReportingExtract"], "q.zhang",
         _trust_service("ec2.amazonaws.com"), deleted=date(2026, 10, 14)),
    # Created for this audit after the period; not in any review listing.
    Role("ITGC-Audit-ReadOnly", ts(2026, 12, 1, 15), [AWS + "SecurityAudit", AWS + "ReadOnlyAccess"],
         "l.fischer", _trust_account(), "Read-only role for external IT audit evidence collection"),
] + [
    Role(f"AWSServiceRoleFor{svc}", ts(2019, 3, 4 + i, 16), [], None,
         _trust_service(f"{host}.amazonaws.com"), path=f"/aws-service-role/{host}.amazonaws.com/")
    for i, (svc, host) in enumerate([("Support", "support"), ("TrustedAdvisor", "trustedadvisor"),
                                     ("Organizations", "organizations"), ("ECS", "ecs"),
                                     ("RDS", "rds")])
]


# ---------------------------------------------------------------------------
# Access reviews
# ---------------------------------------------------------------------------


@dataclass
class Review:
    review_id: str
    label: str
    quarter_end: date
    extract: date
    signoff: date
    omit: tuple[str, ...] = ()
    stale: tuple[str, ...] = ()  # listed although already deleted at the extract date


REVIEWS = [
    Review("UAR-FY26-Q1", "FY2026 Q1", date(2025, 12, 31), date(2026, 1, 5), date(2026, 1, 23)),
    # AC-01 attribute A: signed off 52 days after quarter end (policy 30).
    # AC-08 B: listing still carries r.castillo, deleted 2026-03-04 (stale extract).
    Review("UAR-FY26-Q2", "FY2026 Q2", date(2026, 3, 31), date(2026, 4, 6), date(2026, 5, 22),
           stale=("r.castillo",)),
    # AC-08 B: listing still carries g.ferreira, deleted 2026-06-30 (stale extract).
    Review("UAR-FY26-Q3", "FY2026 Q3", date(2026, 6, 30), date(2026, 7, 6), date(2026, 7, 24),
           stale=("g.ferreira",)),
    # AC-01 IPE: listing omits two accounts that existed in IAM at the extract date.
    Review("UAR-FY26-Q4", "FY2026 Q4", date(2026, 9, 30), date(2026, 10, 5), date(2026, 10, 21),
           omit=("d.whitfield", "svc-recon-batch")),
]

REVIEWER = "m.okafor"
SELF_REVIEW_ALT = "p.raman"
SELF_REVIEW_PLANTED = "UAR-FY26-Q3"  # AC-01 attribute B: reviewer reviewed own access.

# (review_id, principal) -> (decision_date, removal_ticket, removal_date, comment)
REVOKES: dict[tuple[str, str], tuple[date, str | None, date | None, str]] = {
    ("UAR-FY26-Q1", "k.brennan"): (date(2026, 1, 12), "ITSD-1042", date(2026, 1, 13),
                                   "Moved to Customer Support; AWS access no longer required"),
    # AC-01 attribute C: removed 19 business days after the decision (SLA 5).
    ("UAR-FY26-Q2", "j.alvarez"): (date(2026, 4, 14), "ITSD-1187", date(2026, 5, 11),
                                   "Transferred to Sales Operations; finance reporting access not required"),
    # AC-01 attribute C: never actioned; user still present in IAM.
    ("UAR-FY26-Q3", "t.nguyen"): (date(2026, 7, 14), None, None,
                                  "Employee left the company in May"),
    ("UAR-FY26-Q4", "t.nguyen"): (date(2026, 10, 12), None, None,
                                  "Repeat from Q3: terminated 2026-05-15, removal outstanding"),
    ("UAR-FY26-Q4", "legacy-etl-role"): (date(2026, 10, 9), "ITSD-1460", date(2026, 10, 14),
                                         "Legacy ETL decommissioned in September"),
}


# ---------------------------------------------------------------------------
# Writers
# ---------------------------------------------------------------------------


def write(rel: str, data: bytes) -> None:
    path = OUT / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def csv_bytes(header: list[str], rows: list[list[Any]]) -> bytes:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(header)
    for r in rows:
        w.writerow(["" if v is None else v for v in r])
    return buf.getvalue().encode("utf-8")


def yaml_bytes(obj: Any) -> bytes:
    return yaml.safe_dump(obj, sort_keys=False, allow_unicode=True).encode("utf-8")


def iso(d: datetime | None) -> str:
    return d.isoformat() if d else "N/A"


def page(key: str, items: list[Any], request: str) -> dict[str, Any]:
    return {
        key: items,
        "IsTruncated": False,
        "ResponseMetadata": {
            "HTTPStatusCode": 200,
            "RequestId": hashlib.sha256(request.encode()).hexdigest()[:32],
            "RetryAttempts": 0,
        },
    }


def generate(out: Path | None = None) -> None:
    global OUT
    if out is not None:
        OUT = out
    people = build_people()
    by_handle = {p.handle: p for p in people}

    def mail(handle: str) -> str:
        return by_handle[handle].email

    def emp_of(handle: str | None) -> str | None:
        return by_handle[handle].emp_id if handle else None

    # Current-state IAM principals (deleted ones are absent from API output).
    current_humans = [p for p in people if p.iam and p.iam_deleted is None]
    current_humans.sort(key=lambda p: p.iam or "")
    assert len(current_humans) == 34, len(current_humans)
    assert len(SERVICE_USERS) == 8

    def user_arn(name: str, path: str = "/") -> str:
        return f"arn:aws:iam::{ACCOUNT}:user{path}{name}"

    def role_arn(r: Role) -> str:
        return f"arn:aws:iam::{ACCOUNT}:role{r.path}{r.name}"

    users_api: list[dict[str, Any]] = []
    user_details: list[dict[str, Any]] = []
    cr_rows: list[list[Any]] = []

    for p in current_humans:
        assert p.iam and p.iam_created
        u: dict[str, Any] = {"Path": "/", "UserName": p.iam, "UserId": iam_id("AIDA", p.iam),
                             "Arn": user_arn(p.iam), "CreateDate": p.iam_created}
        if p.password_last_used:
            u["PasswordLastUsed"] = p.password_last_used
        users_api.append(u)
        user_details.append({
            "Path": "/", "UserName": p.iam, "UserId": u["UserId"], "Arn": u["Arn"],
            "CreateDate": p.iam_created, "GroupList": sorted(p.groups),
            "AttachedManagedPolicies": [],
            "UserPolicyList": [{"PolicyName": k, "PolicyDocument": v} for k, v in p.inline.items()],
            "Tags": [{"Key": "employee_id", "Value": p.emp_id}],
        })
        k_rot, k_used = p.key if p.key else (None, None)
        cr_rows.append([
            p.iam, u["Arn"], iso(p.iam_created), "true", iso(p.password_last_used),
            iso(p.iam_created + timedelta(days=1)), "N/A", "true" if p.mfa else "false",
            "true" if p.key else "false", iso(k_rot), iso(k_used),
            "us-east-1" if k_used else "N/A", "ecs" if k_used else "N/A",
            "false", "N/A", "N/A", "N/A", "N/A", "false", "N/A", "false", "N/A",
        ])

    for s in sorted(SERVICE_USERS, key=lambda s: s.name):
        arn = user_arn(s.name, "/service/")
        su: dict[str, Any] = {"Path": "/service/", "UserName": s.name,
                              "UserId": iam_id("AIDA", s.name), "Arn": arn, "CreateDate": s.created}
        if s.console_last_used:
            su["PasswordLastUsed"] = s.console_last_used
        users_api.append(su)
        user_details.append({
            "Path": "/service/", "UserName": s.name, "UserId": iam_id("AIDA", s.name), "Arn": arn,
            "CreateDate": s.created, "GroupList": [],
            "AttachedManagedPolicies": [{"PolicyName": s.policy, "PolicyArn": CUST + s.policy}],
            "UserPolicyList": [],
            "Tags": ([{"Key": "purpose", "Value": s.policy}]
                     + ([] if s.owner_tag is None else
                        [{"Key": "owner", "Value": mail(s.owner_tag or s.owner)}])),
        })
        console = s.console_last_used
        k2 = s.key2
        cr_rows.append([
            s.name, arn, iso(s.created), "true" if console else "false", iso(console),
            iso(s.created + timedelta(days=3)) if console else "N/A", "N/A", "false",
            "true", iso(s.key_rotated), iso(s.key_used), "us-east-1" if s.key_used else "N/A",
            "s3" if s.key_used else "N/A",
            "true" if k2 else "false", iso(k2[0]) if k2 else "N/A",
            iso(k2[1]) if k2 else "N/A", "N/A", "N/A", "false", "N/A", "false", "N/A",
        ])
        keys = [{"UserName": s.name, "AccessKeyId": iam_id("AKIA", s.name)[:20],
                 "Status": "Active", "CreateDate": s.key_rotated}]
        if k2:
            keys.append({"UserName": s.name, "AccessKeyId": iam_id("AKIA", s.name + "#2")[:20],
                         "Status": "Active", "CreateDate": k2[0]})
        write(f"aws/iam/ListAccessKeys_{s.name}.json",
              json_bytes([{**page("AccessKeyMetadata", keys, f"ListAccessKeys-{s.name}")}]))

    users_api.sort(key=lambda u: u["UserName"])
    user_details.sort(key=lambda u: u["UserName"])
    cr_rows.sort(key=lambda r: r[0])
    root = [
        "<root_account>", f"arn:aws:iam::{ACCOUNT}:root", "2019-03-04T16:02:11+00:00",
        "not_supported", "2026-07-22T03:14:09+00:00", "not_supported", "not_supported", "true",
        "false", "N/A", "N/A", "N/A", "N/A", "false", "N/A", "N/A", "N/A", "N/A",
        "false", "N/A", "false", "N/A",
    ]
    cr_header = [
        "user", "arn", "user_creation_time", "password_enabled", "password_last_used",
        "password_last_changed", "password_next_rotation", "mfa_active", "access_key_1_active",
        "access_key_1_last_rotated", "access_key_1_last_used_date", "access_key_1_last_used_region",
        "access_key_1_last_used_service", "access_key_2_active", "access_key_2_last_rotated",
        "access_key_2_last_used_date", "access_key_2_last_used_region",
        "access_key_2_last_used_service", "cert_1_active", "cert_1_last_rotated", "cert_2_active",
        "cert_2_last_rotated",
    ]
    write("aws/iam/credential_report.csv", csv_bytes(cr_header, [root, *cr_rows]))

    current_roles = sorted([r for r in ROLES if r.deleted is None], key=lambda r: r.name)
    roles_api = [
        {"Path": r.path, "RoleName": r.name, "RoleId": iam_id("AROA", r.name), "Arn": role_arn(r),
         "CreateDate": r.created, "Description": r.description,
         "AssumeRolePolicyDocument": {"Version": "2012-10-17", "Statement": [
             {"Effect": "Allow", "Principal": r.principal, "Action": "sts:AssumeRole",
              **({"Condition": {"Bool": {"aws:MultiFactorAuthPresent": "true"}}}
                 if r.require_mfa else {})}]},
         "MaxSessionDuration": 3600}
        for r in current_roles
    ]
    role_details = [
        {"Path": r.path, "RoleName": r.name, "RoleId": iam_id("AROA", r.name), "Arn": role_arn(r),
         "CreateDate": r.created,
         "AssumeRolePolicyDocument": roles_api[i]["AssumeRolePolicyDocument"],
         "InstanceProfileList": [], "RolePolicyList": [],
         "AttachedManagedPolicies": [
             {"PolicyName": MANAGED_POLICIES[a][0], "PolicyArn": a} for a in r.policies],
         "Tags": [{"Key": "owner", "Value": mail(r.owner)}] if r.owner else []}
        for i, r in enumerate(current_roles)
    ]
    group_details = [
        {"Path": "/", "GroupName": g, "GroupId": iam_id("AGPA", g),
         "Arn": f"arn:aws:iam::{ACCOUNT}:group/{g}", "CreateDate": GROUP_CREATED,
         "GroupPolicyList": [],
         "AttachedManagedPolicies": [
             {"PolicyName": MANAGED_POLICIES[a][0], "PolicyArn": a} for a in arns]}
        for g, arns in sorted(GROUPS.items())
    ]
    attached = sorted({a for arns in GROUPS.values() for a in arns}
                      | {CUST + s.policy for s in SERVICE_USERS}
                      | {a for r in current_roles for a in r.policies})
    policies = [
        {"PolicyName": MANAGED_POLICIES[a][0], "PolicyId": iam_id("ANPA", a), "Arn": a,
         "Path": "/service-role/" if "/service-role/" in a else "/",
         "DefaultVersionId": "v1", "AttachmentCount": 1, "IsAttachable": True,
         "CreateDate": ts(2019, 3, 4, 16) if a.startswith(CUST) else ts(2015, 2, 6, 18, 40),
         "PolicyVersionList": [{"Document": MANAGED_POLICIES[a][1], "VersionId": "v1",
                                "IsDefaultVersion": True,
                                "CreateDate": ts(2019, 3, 4, 16)}]}
        for a in attached
    ]

    write("aws/iam/ListUsers.json", json_bytes([page("Users", users_api, "ListUsers")]))
    write("aws/iam/ListRoles.json", json_bytes([page("Roles", roles_api, "ListRoles")]))
    authz = page("UserDetailList", user_details, "GetAccountAuthorizationDetails")
    authz.update({"RoleDetailList": role_details, "GroupDetailList": group_details,
                  "Policies": policies})
    write("aws/iam/GetAccountAuthorizationDetails.json", json_bytes([authz]))
    # AC-06: password policy below the company standard (length 8, no symbols); rotation
    # and reuse meet it. Account summary must agree to ListUsers and the credential report.
    write("aws/iam/GetAccountPasswordPolicy.json", json_bytes({"PasswordPolicy": {
        "MinimumPasswordLength": 8, "RequireSymbols": False, "RequireNumbers": True,
        "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True,
        "AllowUsersToChangePassword": True, "ExpirePasswords": True, "MaxPasswordAge": 90,
        "PasswordReusePrevention": 24, "HardExpiry": False}}))
    mfa_users = sum(1 for r in cr_rows if r[7] == "true")
    write("aws/iam/GetAccountSummary.json", json_bytes({"SummaryMap": {
        "Users": len(users_api), "Groups": len(group_details), "Roles": len(roles_api),
        "Policies": len(policies), "MFADevices": mfa_users + 1,
        "MFADevicesInUse": mfa_users + 1, "AccountMFAEnabled": 1 if root[7] == "true" else 0,
        "AccountAccessKeysPresent": 1 if "true" in (root[8], root[13]) else 0,
        "AccountSigningCertificatesPresent": 0, "UsersQuota": 5000, "GroupsQuota": 300}}))
    write("aws/fixture.yaml", yaml_bytes({
        "description": "Synthetic AWS account for Kestrel Ledger, Inc. (fictional). "
                       "Responses are shaped exactly like boto3 paginator output.",
        "account_id": ACCOUNT,
        "caller_identity": CALLER,
        "captured_at": CAPTURED_AT.isoformat(),
        "credential_report_generated_at": CR_GENERATED.isoformat(),
        "call_times": {
            "ListUsers": CAPTURED_AT.isoformat(),
            "ListRoles": (CAPTURED_AT + timedelta(seconds=2)).isoformat(),
            "GetAccountAuthorizationDetails": (CAPTURED_AT + timedelta(seconds=5)).isoformat(),
            "GetAccountPasswordPolicy": (CAPTURED_AT + timedelta(seconds=7)).isoformat(),
            "GetAccountSummary": (CAPTURED_AT + timedelta(seconds=8)).isoformat(),
            "DescribeDBInstances": (CAPTURED_AT + timedelta(seconds=10)).isoformat(),
            "DescribeDBParameters": (CAPTURED_AT + timedelta(seconds=11)).isoformat(),
            "DescribeTrails": (CAPTURED_AT + timedelta(seconds=13)).isoformat(),
            "ListTrails": (CAPTURED_AT + timedelta(seconds=13)).isoformat(),
            "GetTrailStatus": (CAPTURED_AT + timedelta(seconds=14)).isoformat(),
            "GetEventSelectors": (CAPTURED_AT + timedelta(seconds=14)).isoformat(),
            "ListBackupJobs": (CAPTURED_AT + timedelta(seconds=16)).isoformat(),
            "ListBackupPlans": (CAPTURED_AT + timedelta(seconds=17)).isoformat(),
            "GetBackupPlan": (CAPTURED_AT + timedelta(seconds=17)).isoformat(),
            "ListBackupSelections": (CAPTURED_AT + timedelta(seconds=18)).isoformat(),
            "GetBackupSelection": (CAPTURED_AT + timedelta(seconds=18)).isoformat(),
            "ListRestoreJobs": (CAPTURED_AT + timedelta(seconds=19)).isoformat(),
            "DescribeRestoreJob": (CAPTURED_AT + timedelta(seconds=19)).isoformat(),
            "ListRules": (CAPTURED_AT + timedelta(seconds=21)).isoformat(),
            "ListTargetsByRule": (CAPTURED_AT + timedelta(seconds=21)).isoformat(),
            "ListStateMachines": (CAPTURED_AT + timedelta(seconds=22)).isoformat(),
            "ListExecutions": (CAPTURED_AT + timedelta(seconds=23)).isoformat(),
        },
        "event_history_start": EVENT_HISTORY_START.isoformat(),
        "event_history_note": (
            "Synthetic assumption: CloudTrail management-event history is available from "
            "2025-09-01 (e.g. an organization trail queried through CloudTrail Lake). Live "
            "LookupEvents only returns 90 days; earlier removals then raise an IPE exception."
        ),
    }))

    # ---- HR roster and identity map -------------------------------------
    roster_rows = []
    for p in sorted(people, key=lambda p: p.emp_id):
        roster_rows.append([
            p.emp_id, f"{p.first} {p.last}", p.email, p.dept, p.title, emp_of(p.manager),
            p.hire.isoformat(), p.term.isoformat() if p.term else None,
            "Terminated" if p.term else "Active",
        ])
    write("client/hr_roster.csv", csv_bytes(
        ["emp_id", "full_name", "email", "department", "title", "manager_emp_id", "hire_date",
         "termination_date", "status"], roster_rows))
    write("client/hr_roster.csv.meta.yaml", yaml_bytes({
        "report_name": "Worker Roster - All Workers incl. Terminations",
        "source_system": "Workday HCM (synthetic)",
        "parameters": {"as_of_date": "2026-12-18", "include_terminated_since": "2025-10-01",
                       "worker_types": ["Employee"]},
        "generated_by": f"hr.reporting@{DOMAIN}",
        "generated_at": "2026-12-18T21:04:00+00:00",
        "provided_by": f"Noor Hassan, HR Director (noor.hassan@{DOMAIN})",
    }))

    idmap_rows = [[p.emp_id, p.iam, p.github] for p in sorted(people, key=lambda p: p.emp_id)
                  if p.iam or p.github]
    write("client/identity_map.csv", csv_bytes(["emp_id", "iam_user", "github_login"], idmap_rows))
    write("client/identity_map.csv.meta.yaml", yaml_bytes({
        "report_name": "Identity correlation - employee to AWS IAM and GitHub accounts",
        "source_system": "Identity governance register (synthetic)",
        "parameters": {"as_of_date": "2026-12-18", "include_historical_accounts": True},
        "generated_by": f"marcus.okafor@{DOMAIN}",
        "generated_at": "2026-12-18T19:30:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }))

    # ---- Access reviews --------------------------------------------------
    @dataclass
    class Principal:
        name: str
        kind: str
        created: date
        deleted: date | None
        owner: str

        def exists_at(self, d: date) -> bool:
            return self.created <= d and (self.deleted is None or self.deleted > d)

    principals: list[Principal] = []
    for p in people:
        if p.iam and p.iam_created:
            principals.append(Principal(p.iam, "user", p.iam_created.date(), p.iam_deleted,
                                        p.email))
    for s in SERVICE_USERS:
        principals.append(Principal(s.name, "user", s.created.date(), None, mail(s.owner)))
    for r in ROLES:
        if not r.service_linked:
            assert r.owner
            principals.append(Principal(r.name, "role", r.created.date(), r.deleted,
                                        mail(r.owner)))
    principals.sort(key=lambda x: (x.kind != "user", x.name))

    headers, lines = [], []
    for rv in REVIEWS:
        listed = [x for x in principals
                  if (x.exists_at(rv.extract) or x.name in rv.stale) and x.name not in rv.omit]
        for i, x in enumerate(listed):
            reviewer = REVIEWER
            if x.name == REVIEWER and rv.review_id != SELF_REVIEW_PLANTED:
                reviewer = SELF_REVIEW_ALT
            override = REVOKES.get((rv.review_id, x.name))
            if override:
                ddate, ticket, removed, comment = override
                lines.append([rv.review_id, x.name, x.kind, x.owner, mail(reviewer), "Revoke",
                              ddate.isoformat(), ticket, removed.isoformat() if removed else None,
                              comment])
            else:
                ddate = rv.extract + timedelta(days=2 + i % 8)
                lines.append([rv.review_id, x.name, x.kind, x.owner, mail(reviewer), "Retain",
                              ddate.isoformat(), None, None, None])
        headers.append([rv.review_id, rv.label, rv.quarter_end.isoformat(), rv.extract.isoformat(),
                        len(listed), mail(REVIEWER), rv.signoff.isoformat(), mail(REVIEWER)])
    for key in REVOKES:
        assert any(ln[0] == key[0] and ln[1] == key[1] for ln in lines), key

    write("client/access_review_header.csv", csv_bytes(
        ["review_id", "period_label", "quarter_end", "listing_extract_date",
         "listing_record_count", "reviewer_of_record_email", "signoff_date", "signoff_by_email"],
        headers))
    write("client/access_review_lines.csv", csv_bytes(
        ["review_id", "principal_name", "principal_type", "owner_email", "reviewer_email",
         "decision", "decision_date", "removal_ticket", "removal_date", "comment"], lines))
    meta = {
        "source_system": "ServiceNow GRC - Access Certification (synthetic)",
        "parameters": {"campaigns": [r.review_id for r in REVIEWS], "scope": "AWS production account "
                       + ACCOUNT},
        "generated_by": f"marcus.okafor@{DOMAIN}",
        "generated_at": "2026-12-18T19:45:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }
    write("client/access_review_header.csv.meta.yaml",
          yaml_bytes({"report_name": "Access certification campaigns - header and sign-off", **meta}))
    write("client/access_review_lines.csv.meta.yaml",
          yaml_bytes({"report_name": "Access certification campaigns - line-item decisions", **meta}))

    generate_cloudtrail(people, by_handle)
    generate_github(people)
    generate_headcount(people)
    generate_ac03(people)
    generate_cm01(people)
    generate_ac04(people)
    generate_ac07(people)
    generate_ac09()
    generate_cm03()
    backup_jobs, incidents = generate_op01(by_handle)
    incidents += generate_op02(by_handle, backup_jobs)
    incidents += generate_op03(by_handle)
    incidents += generate_op05(by_handle, incidents)
    generate_sd01(by_handle)
    generate_sd02(by_handle)
    write_incidents(incidents)

    print(f"wrote demo data to {OUT}")
    print(f"  IAM users {len(users_api)}, roles {len(roles_api)}, credential report rows "
          f"{len(cr_rows) + 1}, employees {len(people)}, review lines {len(lines)}")


# ---------------------------------------------------------------------------
# AC-02 sources: CloudTrail, GitHub org membership, payroll headcount
# ---------------------------------------------------------------------------

EVENT_HISTORY_START = datetime(2025, 9, 1, tzinfo=UTC)
PERIOD_START, PERIOD_END = date(2025, 10, 1), date(2026, 9, 30)
GITHUB_ORG = "kestrel-ledger"

# Deleted users: (actor handle, deletion time on iam_deleted date)
DELETION_ACTOR = {"g.ferreira": "o.reyes", "h.lindqvist": "o.reyes"}
DELETION_TIME = (20, 15)

# Activity by terminated users after their termination date (AC-02 attribute C).
# (username, time, event source, event name)
POST_TERMINATION_ACTIVITY = {
    # On the termination day itself (allowed), then two days later (exception).
    "b.holt": [(ts(2026, 8, 14, 15, 2), "ecs.amazonaws.com", "DescribeServices"),
               (ts(2026, 8, 16, 2, 41), "s3.amazonaws.com", "ListBuckets"),
               (ts(2026, 8, 16, 2, 43), "ecs.amazonaws.com", "ListClusters")],
    # Never removed; access key used months after termination.
    "t.nguyen": [(ts(2026, 11, 30, 2, 17), "ecs.amazonaws.com", "ListClusters"),
                 (ts(2026, 11, 30, 2, 18), "ecs.amazonaws.com", "DescribeServices")],
}

# GitHub: b.holt's org membership was never removed (AC-02 attribute A).
GITHUB_NOT_REMOVED = {"b.holt"}


def _event(name: str, source: str, when: datetime, actor: str, read_only: bool,
           resources: list[tuple[str, str]], request: dict[str, Any] | None = None,
           key: str | None = None) -> dict[str, Any]:
    eid = hashlib.sha256(f"{name}{when.isoformat()}{actor}{resources}".encode()).hexdigest()
    event_id = f"{eid[:8]}-{eid[8:12]}-{eid[12:16]}-{eid[16:20]}-{eid[20:32]}"
    import json as _json

    detail = {
        "eventVersion": "1.09",
        "userIdentity": {"type": "IAMUser", "userName": actor,
                         "arn": f"arn:aws:iam::{ACCOUNT}:user/{actor}", "accountId": ACCOUNT,
                         **({"accessKeyId": key} if key else {})},
        "eventTime": when.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": source, "eventName": name, "awsRegion": "us-east-1",
        "sourceIPAddress": "203.0.113." + str(int(eid[:2], 16) % 250 + 1),
        "requestParameters": request, "readOnly": read_only, "eventID": event_id,
        "eventType": "AwsApiCall", "managementEvent": True, "recipientAccountId": ACCOUNT,
    }
    ev: dict[str, Any] = {
        "EventId": event_id, "EventName": name, "ReadOnly": "true" if read_only else "false",
        "EventTime": when, "EventSource": source, "Username": actor,
        "Resources": [{"ResourceType": t, "ResourceName": n} for t, n in resources],
        "CloudTrailEvent": _json.dumps(detail, sort_keys=True, separators=(",", ":")),
    }
    if key:
        ev["AccessKeyId"] = key
    return ev


def generate_cloudtrail(people: list[Person], by_handle: dict[str, Person]) -> None:
    events: list[dict[str, Any]] = []
    for p in people:
        if not p.iam or not p.iam_created:
            continue
        if p.iam_created >= EVENT_HISTORY_START:
            events.append(_event("CreateUser", "iam.amazonaws.com", p.iam_created, "m.okafor",
                                 False, [("AWS::IAM::User", p.iam)], {"userName": p.iam}))
        if p.iam_deleted:
            actor = DELETION_ACTOR.get(p.iam, "m.okafor")
            at = datetime(p.iam_deleted.year, p.iam_deleted.month, p.iam_deleted.day,
                          *DELETION_TIME, tzinfo=UTC)
            events.append(_event("DeleteLoginProfile", "iam.amazonaws.com",
                                 at - timedelta(minutes=3), actor, False,
                                 [("AWS::IAM::User", p.iam)], {"userName": p.iam}))
            events.append(_event("DeleteUser", "iam.amazonaws.com", at, actor, False,
                                 [("AWS::IAM::User", p.iam)], {"userName": p.iam}))
    for s in SERVICE_USERS:
        if s.created >= EVENT_HISTORY_START:
            events.append(_event("CreateUser", "iam.amazonaws.com", s.created, "svc-terraform",
                                 False, [("AWS::IAM::User", s.name)],
                                 {"userName": s.name, "path": "/service/"}))
    for r in ROLES:
        if r.service_linked:
            continue
        if r.created >= EVENT_HISTORY_START:
            events.append(_event("CreateRole", "iam.amazonaws.com", r.created, "l.fischer", False,
                                 [("AWS::IAM::Role", r.name)], {"roleName": r.name}))
        if r.deleted:
            at = datetime(r.deleted.year, r.deleted.month, r.deleted.day, 17, 0, tzinfo=UTC)
            events.append(_event("DeleteRole", "iam.amazonaws.com", at, "svc-terraform", False,
                                 [("AWS::IAM::Role", r.name)], {"roleName": r.name}))
    events += provisioning_events(people, by_handle)
    # LookupEvents returns newest first.
    events.sort(key=lambda e: e["EventTime"], reverse=True)
    write("aws/cloudtrail/LookupEvents_EventSource_iam.amazonaws.com.json",
          json_bytes([page("Events", events, "LookupEvents-iam")]))

    for p in people:
        if not (p.iam and p.term):
            continue
        acts = POST_TERMINATION_ACTIVITY.get(p.iam, [])
        key = iam_id("AKIA", p.iam)[:20]
        evs = [_event(name, src, when, p.iam, True, [], None, key) for when, src, name in acts]
        evs.sort(key=lambda e: e["EventTime"], reverse=True)
        write(f"aws/cloudtrail/LookupEvents_Username_{p.iam}.json",
              json_bytes([page("Events", evs, f"LookupEvents-{p.iam}")]))


def generate_github(people: list[Person]) -> None:
    members = []
    for p in sorted(people, key=lambda p: (p.github or "").lower()):
        if not p.github:
            continue
        if p.term and p.iam not in GITHUB_NOT_REMOVED:
            continue
        uid = int(hashlib.sha256(p.github.encode()).hexdigest()[:7], 16)
        members.append({
            "login": p.github, "id": uid, "node_id": f"MDQ6VXNlcj{uid}", "type": "User",
            "site_admin": False, "url": f"https://api.github.com/users/{p.github}",
            "html_url": f"https://github.com/{p.github}",
        })
    write("github/orgs_members.json", json_bytes([members]))
    write("github/orgs_members_role_admin.json",
          json_bytes([[m for m in members if m["login"] in GITHUB_OWNERS]]))
    write("github/orgs_members_filter_2fa_disabled.json", json_bytes([[]]))
    # AC-06: every member has 2FA today, but the organization does not require it.
    write("github/orgs.json", json_bytes([{
        "login": GITHUB_ORG, "id": 91827364, "type": "Organization",
        "two_factor_requirement_enabled": False, "default_repository_permission": "read",
        "members_can_create_repositories": False, "plan": {"name": "enterprise"}}]))
    write("github/fixture.yaml", yaml_bytes({
        "description": "Synthetic GitHub organization for Kestrel Ledger, Inc. (fictional). "
                       "Responses are shaped like the GitHub REST API, one list per page.",
        "org": GITHUB_ORG,
        "token_owner": "itgc-audit-reader",
        "captured_at": (CAPTURED_AT + timedelta(seconds=20)).isoformat(),
        "audit_log_history_start": "2025-06-01T00:00:00+00:00",
        "audit_log_history_note": (
            "Stands in for audit log streaming retained beyond GitHub's 180-day API window."),
    }))


def generate_headcount(people: list[Person]) -> None:
    def active_on(p: Person, d: date) -> bool:
        return p.hire <= d and (p.term is None or p.term >= d)

    opening = sum(1 for p in people if p.hire < PERIOD_START and active_on(p, PERIOD_START))
    hires = sum(1 for p in people if PERIOD_START <= p.hire <= PERIOD_END)
    terms = sum(1 for p in people if p.term and PERIOD_START <= p.term <= PERIOD_END)
    closing = sum(1 for p in people if p.hire <= PERIOD_END
                  and (p.term is None or p.term > PERIOD_END))
    assert opening + hires - terms == closing, (opening, hires, terms, closing)
    write("client/hr_headcount_rollforward.csv", csv_bytes(
        ["period_start", "period_end", "opening_headcount", "hires", "terminations",
         "closing_headcount"],
        [[PERIOD_START.isoformat(), PERIOD_END.isoformat(), opening, hires, terms, closing]]))
    write("client/hr_headcount_rollforward.csv.meta.yaml", yaml_bytes({
        "report_name": "Headcount roll-forward by pay period, FY2026",
        "source_system": "Payroll (ADP Workforce Now, synthetic)",
        "parameters": {"period_start": PERIOD_START.isoformat(),
                       "period_end": PERIOD_END.isoformat(), "worker_types": ["Employee"]},
        "generated_by": f"payroll.reporting@{DOMAIN}",
        "generated_at": "2026-12-17T14:10:00+00:00",
        "provided_by": f"Isaac Boateng, AP Specialist (isaac.boateng@{DOMAIN})",
    }))


# ---------------------------------------------------------------------------
# AC-03 sources: privileged access register, root usage log, root CloudTrail
# ---------------------------------------------------------------------------

# AC-03 attribute A: rkhan-kl is an org owner with no register entry.
GITHUB_OWNERS = {"lfischer-kl", "wchen-kl", "rkhan-kl"}

# (system, principal_type, principal, justification, approver handle, approved_on)
# AC-03 attribute A: r.dubois (admin through inline policy) is deliberately absent.
PRIV_REGISTER = [
    ("AWS", "user", "m.okafor", "IT Manager: account administration and incident response",
     "p.raman", date(2024, 1, 15)),
    ("AWS", "user", "l.fischer", "Security Lead: security tooling and incident response",
     "m.okafor", date(2024, 1, 15)),
    ("AWS", "user", "p.osei", "Cloud Platform Engineer: infrastructure administration",
     "m.okafor", date(2024, 3, 4)),
    ("AWS", "user", "o.reyes", "Systems Administrator: backup and patch administration",
     "m.okafor", date(2024, 1, 15)),
    ("AWS", "role", "OrganizationAccountAccessRole",
     "Cross-account administration from the management account; MFA required",
     "p.raman", date(2024, 1, 15)),
    ("AWS", "role", "break-glass-admin", "Emergency access; use requires an incident ticket",
     "p.raman", date(2024, 1, 15)),
    ("GitHub", "owner", "lfischer-kl", "Security Lead: organization security settings",
     "m.okafor", date(2024, 2, 1)),
    ("GitHub", "owner", "wchen-kl", "Director of Engineering: repository administration",
     "m.okafor", date(2024, 2, 1)),
]

# Root use. 2026-02-10 is logged and approved; 2026-07-22 is not (AC-03 attribute C).
ROOT_USE = [
    (ts(2026, 2, 10, 16, 2), "signin.amazonaws.com", "ConsoleLogin"),
    (ts(2026, 2, 10, 16, 5), "account.amazonaws.com", "PutContactInformation"),
    (ts(2026, 7, 22, 3, 14, 9), "signin.amazonaws.com", "ConsoleLogin"),
    (ts(2026, 7, 22, 3, 16), "ec2.amazonaws.com", "DescribeInstances"),
    (ts(2026, 7, 22, 3, 18), "s3.amazonaws.com", "ListBuckets"),
]
ROOT_USAGE_LOG = [
    (date(2026, 2, 10), "Update account primary contact (requires root)", "ITSD-1121",
     "p.raman", date(2026, 2, 9)),
]


def generate_ac03(people: list[Person]) -> None:
    by_handle = {p.handle: p for p in people}
    write("client/privileged_access_register.csv", csv_bytes(
        ["system", "principal_type", "principal_name", "justification", "approved_by_email",
         "approved_on"],
        [[s, t, n, j, by_handle[a].email, d.isoformat()]
         for s, t, n, j, a, d in PRIV_REGISTER + DB_REGISTER]))
    write("client/privileged_access_register.csv.meta.yaml", yaml_bytes({
        "report_name": "Privileged access register",
        "source_system": "IT security register, SharePoint list (synthetic)",
        "parameters": {"as_of_date": "2026-12-18",
                       "systems": ["AWS production", "GitHub", "Production databases"]},
        "generated_by": f"lena.fischer@{DOMAIN}",
        "generated_at": "2026-12-18T18:00:00+00:00",
        "provided_by": f"Lena Fischer, Security Lead (lena.fischer@{DOMAIN})",
    }))
    write("client/root_usage_log.csv", csv_bytes(
        ["use_date", "activity", "ticket", "approved_by_email", "approved_on"],
        [[u.isoformat(), act, t, by_handle[a].email, ad.isoformat()]
         for u, act, t, a, ad in ROOT_USAGE_LOG]))
    write("client/root_usage_log.csv.meta.yaml", yaml_bytes({
        "report_name": "Root account break-glass usage log",
        "source_system": "IT security register, SharePoint list (synthetic)",
        "parameters": {"from": "2025-10-01", "to": "2026-12-18"},
        "generated_by": f"lena.fischer@{DOMAIN}",
        "generated_at": "2026-12-18T18:05:00+00:00",
        "provided_by": f"Lena Fischer, Security Lead (lena.fischer@{DOMAIN})",
    }))
    evs = [_event(name, src, when, "root", name != "PutContactInformation", [])
           for when, src, name in ROOT_USE]
    for e in evs:  # root identity, not an IAM user
        e["CloudTrailEvent"] = e["CloudTrailEvent"].replace(
            '"type":"IAMUser"', '"type":"Root"').replace(
            f"arn:aws:iam::{ACCOUNT}:user/root", f"arn:aws:iam::{ACCOUNT}:root")
    evs.sort(key=lambda e: e["EventTime"], reverse=True)
    write("aws/cloudtrail/LookupEvents_Username_root.json",
          json_bytes([page("Events", evs, "LookupEvents-root")]))


# ---------------------------------------------------------------------------
# CM-01 sources: repositories, pull requests, commits, CI check runs, tickets
# ---------------------------------------------------------------------------

REPOS = [  # (name, topics, archived)
    ("docs-site", ["docs"], False),
    ("ledger-api", ["production", "sox"], False),
    ("ml-sandbox", [], True),
    ("recon-service", ["production"], False),
]
# (repo, first PR number, in-period merges, authors, ticket approver handle, checks)
CM_REPOS = [
    ("ledger-api", 410, 32,
     ["abrooks-kl", "bchoi", "cward-kl", "dibrahim", "fnakamura", "irossi", "kwalsh-dev",
      "mhaddad", "nberg-kl", "snovak", "ueze-kl"],
     "w.chen", ["build", "unit-tests", "integration-tests"]),
    ("recon-service", 120, 20, ["esantos-data", "jmurphy-kl", "cward-kl", "mhaddad"],
     "q.zhang", ["build", "unit-tests"]),
]
# Planted CM-01 conditions, keyed by (repo, index of the in-period merge, 0-based).
# Positions were chosen so that, with seed 20261219, some fall inside the CM-01 sample
# and some outside it (see docs/demo-data.md).
CM_NO_TICKET = {("ledger-api", 7)}          # A + C: no change ticket referenced
CM_LATE_APPROVAL = {("ledger-api", 19)}     # C: ticket approved the day after merge
CM_SELF_APPROVED = {("ledger-api", 26)}     # C: ticket approved by the change author
CM_FAILED_CHECK = {("recon-service", 4)}    # B: merged with a failing unit-tests run
CM_EMERGENCY = {("recon-service", 13)}      # not a CM-01 exception: Emergency -> CM-04
# Planted CM-04 conditions (emergency tickets; CM-01 C is N/A for these).
CM4_LATE_RETRO = {("ledger-api", 12)}       # A: retrospective approval 8 days later
CM4_NO_REASON = {("recon-service", 16)}     # B: emergency ticket with no reason recorded
CM4_REASONS = {
    ("recon-service", 13): "Trial balance export timing out at month end; close reporting "
                           "blocked (INC-3107).",
    ("ledger-api", 12): "Bank statement files with a byte-order mark rejected; cash postings "
                        "halted (INC-3088).",
}
CM_BRANCH_REF_ONLY = {("ledger-api", 3), ("recon-service", 9)}  # ticket in branch name only
# Planted CM-02 conditions (same index scheme). With seed 20261219 the CM-02 sample
# includes ledger-api#421, #442 and recon-service#128; ledger-api#435 falls outside.
CM2_COAUTHOR_APPROVER = {("ledger-api", 9)}   # A: an approver also pushed commits to the PR
CM2_AUTHOR_MERGED = {("recon-service", 6), ("ledger-api", 22)}  # B: author merged own PR
CM2_STALE_APPROVAL = {("ledger-api", 29)}     # C: only approval predates the final commit
CM2_REREVIEW = {("ledger-api", 2)}            # not an exception: changes requested, then approved
# A + C: direct push to main without a pull request (CI still ran on push).
CM_DIRECT_PUSH = ("recon-service", ts(2026, 6, 18, 22, 41), "posei-ops",
                  "Increase reconciliation batch timeout to 900s")

CM_TITLES = [
    "Add idempotency key to journal posting", "Validate currency codes on import",
    "Paginate trial balance export", "Fix accrual reversal date handling",
    "Upgrade PostgreSQL driver", "Add audit fields to vendor master",
    "Round FX revaluation to 2 dp", "Retry bank feed download on 503",
    "Add period lock check to manual journals", "Cache chart of accounts lookups",
    "Harden CSV parser against BOM", "Add metrics for posting latency",
]


def _sha(*parts: Any) -> str:
    return hashlib.sha1(":".join(map(str, parts)).encode()).hexdigest()


def _gh_time(d: datetime) -> str:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ")


def write_review_data(repo: str, p: dict[str, Any], key: tuple[str, int], i: int, author: str,
                      authors: list[str], merged: datetime) -> None:
    """PR detail (merged_by), reviews and commits for one merged pull request."""
    def user(login: str) -> dict[str, Any]:
        return {"login": login, "id": int(_sha(login)[:7], 16), "type": "User"}

    num, head = p["number"], p["head"]["sha"]
    reviewer = authors[(i + 3) % len(authors)]
    first = _sha(repo, num, "c1")
    commits = [(first, author, merged - timedelta(days=1)), (head, author, merged - timedelta(hours=5))]
    reviews: list[tuple[str, str, datetime, str]] = []  # (login, state, at, commit)
    merger = reviewer
    no_ticket = key in CM_NO_TICKET
    if no_ticket:  # hotfix merged by its author with no review (bypass)
        merger = author
    elif key in CM2_STALE_APPROVAL:
        reviews.append((reviewer, "APPROVED", merged - timedelta(hours=6), first))
    else:
        if key in CM2_REREVIEW:
            reviews.append((reviewer, "CHANGES_REQUESTED", merged - timedelta(hours=20), first))
            reviews.append((author, "COMMENTED", merged - timedelta(hours=19), first))
        reviews.append((reviewer, "APPROVED", merged - timedelta(hours=1), head))
    if key in CM2_COAUTHOR_APPROVER:
        co = authors[(i + 5) % len(authors)]
        commits[1] = (head, co, merged - timedelta(hours=5))
        reviews.append((co, "APPROVED", merged - timedelta(minutes=40), head))
    if key in CM2_AUTHOR_MERGED:
        merger = author
    detail = {**p, "merged": True, "merged_by": user(merger)}
    write(f"github/repos_{repo}_pulls_{num}.json", json_bytes([detail]))
    write(f"github/repos_{repo}_pulls_{num}_reviews.json", json_bytes([[
        {"id": int(_sha(repo, num, "review", k)[:9], 16), "user": user(login), "state": state,
         "submitted_at": _gh_time(at), "commit_id": commit, "body": ""}
        for k, (login, state, at, commit) in enumerate(reviews)]]))
    prev = _sha(repo, "base")
    rows = []
    for sha, login, at in commits:
        rows.append({"sha": sha, "author": user(login), "committer": user(login),
                     "commit": {"message": f"WIP {p['title']}" if sha != head else p["title"],
                                "author": {"name": login, "date": _gh_time(at)},
                                "committer": {"name": login, "date": _gh_time(at)}},
                     "parents": [{"sha": prev}]})
        prev = sha
    write(f"github/repos_{repo}_pulls_{num}_commits.json", json_bytes([rows]))


def generate_cm01(people: list[Person]) -> None:
    by_login = {p.github: p for p in people if p.github}
    by_handle = {p.handle: p for p in people}
    write("github/orgs_repos.json", json_bytes([[
        {"name": n, "full_name": f"{GITHUB_ORG}/{n}", "private": True, "archived": a,
         "default_branch": "main", "topics": t,
         "html_url": f"https://github.com/{GITHUB_ORG}/{n}"} for n, t, a in REPOS]]))

    tickets: list[list[Any]] = []
    tno = 2001

    def ticket(summary: str, ctype: str, repo: str | None, requester: str, created: datetime,
               approver: str | None, approved: datetime | None, status: str,
               reason: str = "", ci: str = "") -> str:
        nonlocal tno
        tid = f"CHG-{tno}"
        tno += 1
        tickets.append([tid, summary, ctype, repo or "", requester, iso(created),
                        approver or "", iso(approved) if approved else "", status,
                        reason, ci])
        return tid

    def check_run(name: str, conclusion: str, at: datetime, sha: str) -> dict[str, Any]:
        rid = int(_sha("run", sha, name)[:9], 16)
        return {"id": rid, "name": name, "head_sha": sha, "status": "completed",
                "conclusion": conclusion, "started_at": _gh_time(at - timedelta(minutes=6)),
                "completed_at": _gh_time(at), "app": {"slug": "github-actions"}}

    def user(login: str) -> dict[str, Any]:
        return {"login": login, "id": int(_sha(login)[:7], 16), "type": "User"}

    for repo, first_no, n, authors, approver, checks in CM_REPOS:
        pulls: list[dict[str, Any]] = []
        commits: list[dict[str, Any]] = []
        number = first_no

        def pr(title: str, body: str, branch: str, author: str, created: datetime,
               merged: datetime | None, repo: str = repo,
               pulls: list[dict[str, Any]] = pulls) -> dict[str, Any]:
            nonlocal number
            num, number = number, number + 1
            head = _sha(repo, num, "head")
            merge = _sha(repo, num, "merge") if merged else None
            obj = {
                "number": num, "state": "closed", "title": title, "body": body,
                "user": user(author), "created_at": _gh_time(created),
                "closed_at": _gh_time(merged or created + timedelta(days=2)),
                "merged_at": _gh_time(merged) if merged else None, "merge_commit_sha": merge,
                "head": {"ref": branch, "sha": head}, "base": {"ref": "main"},
                "html_url": f"https://github.com/{GITHUB_ORG}/{repo}/pull/{num}",
            }
            pulls.append(obj)
            return obj

        # Before the period (excluded by the merge date).
        for k in range(2):
            m = ts(2025, 9, 15 + 5 * k, 15)
            t = ticket(f"{CM_TITLES[k]} ({repo})", "Normal", repo,
                       by_login[authors[k]].email, m - timedelta(days=4),
                       by_handle[approver].email, m - timedelta(days=2), "Closed")
            pr(f"{t}: {CM_TITLES[k]}", f"Change ticket: {t}", f"feature/{t.lower()}",
               authors[k], m - timedelta(days=3), m)

        step = 360 // n
        for i in range(n):
            key = (repo, i)
            merged = ts(2025, 10, 1, 14 + i % 4, (i * 17) % 60) + timedelta(days=3 + i * step)
            author = authors[i % len(authors)]
            title = CM_TITLES[(i + len(repo)) % len(CM_TITLES)]
            requester = by_login[author].email
            emergency = key in CM_EMERGENCY | CM4_LATE_RETRO | CM4_NO_REASON
            ctype = "Emergency" if emergency else "Normal" if i % 3 else "Standard"
            approved = merged - timedelta(days=1, hours=3 + i % 5)
            appr = by_handle[approver].email
            if key in CM_LATE_APPROVAL or emergency:
                approved = merged + timedelta(hours=26)
            if key in CM4_LATE_RETRO:
                approved = merged + timedelta(days=8, hours=2)
            if key in CM_SELF_APPROVED:
                appr = requester
            if key in CM_NO_TICKET:
                p = pr(f"Hotfix: {title.lower()}", "Urgent fix, see Slack thread.",
                       f"fix/{title.lower().replace(' ', '-')[:24]}", author,
                       merged - timedelta(hours=5), merged)
            else:
                created = merged - (timedelta(hours=2) if emergency else timedelta(days=4))
                t = ticket(f"{title} ({repo})", ctype, repo, requester, created, appr, approved,
                           "Closed", CM4_REASONS.get(key, ""))
                if key in CM_BRANCH_REF_ONLY:
                    p = pr(title, "Testing: CI unit and integration suites.",
                           f"feature/{t.lower()}-{title.lower().split()[0]}", author,
                           merged - timedelta(days=2), merged)
                else:
                    p = pr(f"{t}: {title}", f"Change ticket: {t}\n\nTesting: CI suites.",
                           f"feature/{t.lower()}", author, merged - timedelta(days=2), merged)
            if i == n // 2:  # closed without merging: not a change
                pr(f"Spike: {CM_TITLES[i % 12].lower()}", "", "spike/try-out", author,
                   merged - timedelta(days=6), None)
            runs = [check_run(c, "success", merged - timedelta(hours=2, minutes=5 * j),
                              p["head"]["sha"]) for j, c in enumerate(checks)]
            if key in CM_FAILED_CHECK:
                runs[1]["conclusion"] = "failure"
            if i % 5 == 0:
                runs.append(check_run("codeql", "skipped", merged - timedelta(hours=2),
                                      p["head"]["sha"]))
            write(f"github/repos_{repo}_commits_{p['head']['sha']}_check-runs.json",
                  json_bytes([{"total_count": len(runs), "check_runs": runs}]))
            write_review_data(repo, p, key, i, author, authors, merged)
            commits.append({
                "sha": p["merge_commit_sha"], "author": user(author),
                "committer": {"login": "web-flow", "id": 19864447, "type": "User"},
                "commit": {"message": f"{p['title']} (#{p['number']})",
                           "author": {"name": author, "date": _gh_time(merged)},
                           "committer": {"name": "GitHub", "date": _gh_time(merged)}},
                "parents": [{"sha": "?"}],
            })

        # After the period (excluded by the merge date).
        m = ts(2026, 10, 6, 15)
        t = ticket(f"{CM_TITLES[3]} ({repo})", "Normal", repo, by_login[authors[0]].email,
                   m - timedelta(days=4), by_handle[approver].email, m - timedelta(days=2),
                   "Closed")
        pr(f"{t}: {CM_TITLES[3]}", f"Change ticket: {t}", f"feature/{t.lower()}", authors[0],
           m - timedelta(days=2), m)

        if repo == CM_DIRECT_PUSH[0]:
            _r, at, login, msg = CM_DIRECT_PUSH
            sha = _sha(repo, "direct-push")
            commits.append({
                "sha": sha, "author": user(login), "committer": user(login),
                "commit": {"message": msg, "author": {"name": login, "date": _gh_time(at)},
                           "committer": {"name": login, "date": _gh_time(at)}},
                "parents": [{"sha": "?"}],
            })
            write(f"github/repos_{repo}_commits_{sha}_pulls.json", json_bytes([[]]))
            runs = [check_run(c, "success", at + timedelta(minutes=9 + j), sha)
                    for j, c in enumerate(checks)]
            write(f"github/repos_{repo}_commits_{sha}_check-runs.json",
                  json_bytes([{"total_count": len(runs), "check_runs": runs}]))

        commits.sort(key=lambda c: c["commit"]["committer"]["date"])
        prev = _sha(repo, "base")
        for c in commits:
            c["parents"] = [{"sha": prev}]
            prev = c["sha"]
        commits.reverse()  # the commits API lists newest first
        write(f"github/repos_{repo}_commits.json", json_bytes([commits]))
        pulls.sort(key=lambda p: p["number"], reverse=True)
        write(f"github/repos_{repo}_pulls.json", json_bytes([pulls]))

    # Tickets that are not code changes, and one rejected request.
    ticket("Rotate TLS certificate on reporting load balancer", "Standard", None,
           by_handle["p.osei"].email, ts(2026, 1, 20), by_handle["m.okafor"].email,
           ts(2026, 1, 21), "Closed")
    ticket("Increase RDS storage for ledger database", "Normal", None, by_handle["p.osei"].email,
           ts(2026, 4, 2), by_handle["m.okafor"].email, ts(2026, 4, 3), "Closed")
    ticket("Disable legacy SFTP endpoint", "Normal", None, by_handle["r.dubois"].email,
           ts(2026, 8, 5), None, None, "Rejected")
    # CM-04: an emergency raised and then withdrawn; no change reached main (IPE-CM04-02).
    ticket("Roll back bank feed parser (recon-service)", "Emergency", "recon-service",
           by_handle["q.zhang"].email, ts(2026, 4, 9, 7, 30), None, None, "Cancelled",
           "Suspected duplicate statement lines; withdrawn after the bank resent the file.")
    # OP-04: tickets for job schedule rules (configuration item = rule name).
    ops, mgr = by_handle["p.osei"].email, by_handle["m.okafor"].email
    ticket("Schedule month-end accruals posting job", "Normal", None, ops,
           ts(2026, 1, 12, 10), mgr, ts(2026, 1, 14, 16), "Closed", ci="month-end-accruals")
    ticket("Point nightly GL batch at the new FX rates feed", "Normal", None, ops,
           ts(2026, 4, 20, 11), ops, ts(2026, 4, 21, 9, 30), "Closed",
           ci="gl-nightly-close")  # OP-04 B: approved by the engineer who made it
    ticket("Move nightly GL batch to 01:30", "Normal", None, ops, ts(2026, 5, 4, 14), None,
           None, "Cancelled", ci="gl-nightly-close")  # never implemented (IPE-OP04-03)
    ticket("Run month-end accruals at 06:00 after the upstream feed moved", "Normal", None,
           ops, ts(2026, 6, 12, 9), mgr, ts(2026, 6, 15, 11), "Closed",
           ci="month-end-accruals")  # OP-04 A: raised and approved after the change
    ticket("Billing platform cutover: pause invoice sync 3 to 7 August", "Normal", None, ops,
           ts(2026, 7, 27, 10), mgr, ts(2026, 7, 29, 15), "Closed", ci="ar-invoice-sync")
    tickets.sort(key=lambda r: r[0])
    write("client/change_tickets.csv", csv_bytes(
        ["ticket_id", "summary", "change_type", "repository", "requested_by_email",
         "created_at", "approved_by_email", "approved_at", "status", "emergency_reason",
         "configuration_item"],
        tickets))
    write("client/change_tickets.csv.meta.yaml", yaml_bytes({
        "report_name": "Change requests, all statuses",
        "source_system": "IT service management tool, CHG project (synthetic)",
        "parameters": {"project": "CHG", "created_from": "2025-07-01",
                       "created_to": "2026-12-18", "statuses": "all", "timezone": "UTC"},
        "generated_by": f"marcus.okafor@{DOMAIN}",
        "generated_at": "2026-12-18T20:10:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }))


# ---------------------------------------------------------------------------
# AC-04 sources: provisioning grants, GitHub org audit log, access requests
# ---------------------------------------------------------------------------

# Grants made when each in-period account was provisioned (CloudTrail).
# AC-04 attribute D: n.patel was also given DataEngineering, which was not requested,
# and removed again on 2026-03-02 (current-state IAM no longer shows it).
PROVISIONING_GRANTS: dict[str, list[tuple[str, str]]] = {
    "n.patel": [("group", "Engineering"), ("group", "DataEngineering")],
    "e.morrison": [("group", "FinanceReporting")],
    "d.whitfield": [("group", "DataEngineering")],
    "y.tanaka": [("group", "Engineering")],
    "svc-recon-batch": [("policy", "ReconBatchRuntime")],
    "ext.vendor-dba": [("policy", "ReadOnlyAccess")],
}
UNREQUESTED_REMOVED = ("n.patel", "DataEngineering", ts(2026, 3, 2, 11, 40))
# An external contractor account created and deleted inside the period: it is absent
# from ListUsers and enters the population only through CloudTrail.
EXTERNAL_ACCOUNT = ("ext.vendor-dba", ts(2026, 1, 5, 13, 10), ts(2026, 2, 20, 17, 30))

# GitHub org membership changes (org audit log).
GITHUB_ADDS = {"npatel-kl": (ts(2026, 2, 10, 10, 12), "lfischer-kl"),
               "dwhitfield-data": (ts(2026, 8, 4, 9, 30), "wchen-kl")}

# (id, system, account, type, requested_for handle or email, access, requested,
#  approver handle or None, approved, status)
ACCESS_REQUESTS = [
    ("AR-3101", "AWS", "n.patel", "human", "n.patel", "group:Engineering",
     ts(2026, 2, 4, 16), "w.chen", ts(2026, 2, 5, 15), "Fulfilled"),
    ("AR-3102", "GitHub", "npatel-kl", "human", "n.patel", "role:member",
     ts(2026, 2, 4, 16, 5), "w.chen", ts(2026, 2, 5, 15, 2), "Fulfilled"),
    ("AR-3104", "AWS", "ext.vendor-dba", "external", "dba.contractor@vendor.example",
     "policy:ReadOnlyAccess", ts(2025, 12, 29, 10), "m.okafor", ts(2026, 1, 2, 9, 30),
     "Closed"),
    # AC-04 attribute C: approved by a peer, not the line manager or a system owner.
    ("AR-3115", "AWS", "e.morrison", "human", "e.morrison", "group:FinanceReporting",
     ts(2026, 5, 12, 14), "h.kim", ts(2026, 5, 14, 11), "Fulfilled"),
    ("AR-3121", "AWS", "t.baker", "human", "t.baker", "group:Admins",
     ts(2026, 6, 8, 9), None, None, "Rejected"),
    # AC-04 attribute B: approved the morning after the account was created.
    ("AR-3130", "AWS", "d.whitfield", "human", "d.whitfield", "group:DataEngineering",
     ts(2026, 7, 30, 12), "q.zhang", ts(2026, 8, 4, 10, 5), "Fulfilled"),
    # AC-04 attribute A: no request for GitHub dwhitfield-data.
    ("AR-3134", "AWS", "svc-recon-batch", "service", "q.zhang", "policy:ReconBatchRuntime",
     ts(2026, 9, 10, 15), "m.okafor", ts(2026, 9, 14, 16), "Fulfilled"),
    ("AR-3150", "AWS", "y.tanaka", "human", "y.tanaka", "group:Engineering",
     ts(2026, 10, 27, 10), "w.chen", ts(2026, 10, 29, 9), "Fulfilled"),
]


def provisioning_events(people: list[Person], by_handle: dict[str, Person]) -> list[dict[str, Any]]:
    created = {p.iam: p.iam_created for p in people if p.iam and p.iam_created}
    created.update({s.name: s.created for s in SERVICE_USERS})
    name, made, gone = EXTERNAL_ACCOUNT
    created[name] = made
    evs = [
        _event("CreateUser", "iam.amazonaws.com", made, "m.okafor", False,
               [("AWS::IAM::User", name)], {"userName": name, "path": "/external/"}),
        _event("DeleteUser", "iam.amazonaws.com", gone, "m.okafor", False,
               [("AWS::IAM::User", name)], {"userName": name}),
    ]
    for user, grants in PROVISIONING_GRANTS.items():
        actor = "svc-terraform" if user.startswith("svc-") else "m.okafor"
        for i, (kind, target) in enumerate(grants):
            at = created[user] + timedelta(minutes=2 + i)
            if kind == "group":
                evs.append(_event("AddUserToGroup", "iam.amazonaws.com", at, actor, False,
                                  [("AWS::IAM::Group", target), ("AWS::IAM::User", user)],
                                  {"groupName": target, "userName": user}))
            else:
                arn = (AWS if target in ("ReadOnlyAccess",) else CUST) + target
                evs.append(_event("AttachUserPolicy", "iam.amazonaws.com", at, actor, False,
                                  [("AWS::IAM::Policy", arn), ("AWS::IAM::User", user)],
                                  {"policyArn": arn, "userName": user}))
    user, group, at = UNREQUESTED_REMOVED
    evs.append(_event("RemoveUserFromGroup", "iam.amazonaws.com", at, "m.okafor", False,
                      [("AWS::IAM::Group", group), ("AWS::IAM::User", user)],
                      {"groupName": group, "userName": user}))
    return evs


def _ms(d: datetime) -> int:
    return int(d.timestamp() * 1000)


def generate_ac04(people: list[Person]) -> None:
    by_handle = {p.handle: p for p in people}
    by_login = {p.github: p for p in people if p.github}
    events: list[tuple[datetime, str, str, str]] = []  # (when, action, actor, user)
    for login, (at, actor) in GITHUB_ADDS.items():
        events.append((at, "org.add_member", actor, login))
    for login, p in sorted(by_login.items()):
        if p.term and PERIOD_START <= p.term <= PERIOD_END and p.iam not in GITHUB_NOT_REMOVED:
            events.append((datetime(p.term.year, p.term.month, p.term.day, 18, 5, tzinfo=UTC),
                           "org.remove_member", "lfischer-kl", login))
    events.append((ts(2026, 3, 17, 13), "repo.create", "wchen-kl", ""))
    events.append((ts(2026, 6, 2, 8, 45), "team.add_member", "wchen-kl", "npatel-kl"))
    # CM-03 B: the CM-01 direct push bypassed recon-service's branch protection.
    events.append((CM_DIRECT_PUSH[1], "protected_branch.policy_override", CM_DIRECT_PUSH[2],
                   ""))
    events.sort()
    out = []
    for at, action, actor, user in events:
        e: dict[str, Any] = {"@timestamp": _ms(at), "action": action, "actor": actor,
                             "org": GITHUB_ORG, "created_at": _ms(at),
                             "_document_id": _sha("audit", at.isoformat(), action, user)[:22]}
        if user:
            e["user"] = user
        if action == "repo.create":
            e["repo"] = f"{GITHUB_ORG}/fx-rates-loader"
        if action.startswith("protected_branch."):
            e["repo"], e["branch"] = f"{GITHUB_ORG}/{CM_DIRECT_PUSH[0]}", "main"
        out.append(e)
    write("github/orgs_audit-log.json", json_bytes([out]))

    def mail(who: str) -> str:
        return who if "@" in who else by_handle[who].email

    rows = [[rid, system, acct, kind, mail(who), access, iso(req),
             mail(appr) if appr else "", iso(at) if at else "", status]
            for rid, system, acct, kind, who, access, req, appr, at, status in ACCESS_REQUESTS]
    write("client/access_requests.csv", csv_bytes(
        ["request_id", "system", "account_name", "account_type", "requested_for_email",
         "access_requested", "requested_at", "approved_by_email", "approved_at", "status"],
        rows))
    write("client/access_requests.csv.meta.yaml", yaml_bytes({
        "report_name": "Access requests, all statuses",
        "source_system": "IT service management tool, access request catalog (synthetic)",
        "parameters": {"catalog_item": "System access", "created_from": "2025-07-01",
                       "created_to": "2026-12-18", "statuses": "all", "timezone": "UTC"},
        "generated_by": f"marcus.okafor@{DOMAIN}",
        "generated_at": "2026-12-18T20:20:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }))


# ---------------------------------------------------------------------------
# AC-07 privileged database access
# ---------------------------------------------------------------------------

# (identifier, engine, environment, master, iam auth, log exports, parameter group,
#  activity stream). recon-prod exports PostgreSQL logs but its default parameter
# group does not load pgaudit, so statements are not audited (AC-07 attribute C).
RDS_INSTANCES = [
    ("analytics-dev", "postgres", "development", "postgres", False, [], "default.postgres15",
     None),
    ("ledger-prod", "postgres", "production", "postgres", True, ["postgresql", "upgrade"],
     "ledger-prod-pg15", None),
    ("recon-prod", "postgres", "production", "postgres", False, ["postgresql"],
     "default.postgres15", None),
]
PG_PARAMS = {
    "ledger-prod-pg15": {"shared_preload_libraries": "pg_stat_statements,pgaudit",
                         "pgaudit.log": "write,ddl,role", "log_connections": "1",
                         "rds.force_ssl": "1"},
    "default.postgres15": {"shared_preload_libraries": "pg_stat_statements",
                           "log_connections": "0"},
}
# (database, user, type, privileges, owner handle, auth, created, last login)
DB_ACCOUNTS = [
    ("ledger-prod", "postgres", "master", "rds_superuser", "p.osei", "password",
     date(2021, 5, 17), ts(2026, 3, 2, 22, 10)),
    ("ledger-prod", "app_ledger", "service", "SELECT;INSERT;UPDATE;DELETE", "w.chen",
     "password", date(2021, 5, 17), ts(2026, 12, 19, 15, 1)),
    ("ledger-prod", "p_osei", "named", "rds_superuser", "p.osei", "iam", date(2022, 1, 10),
     ts(2026, 11, 30, 18, 4)),
    # A: developer with write access to the ledger and no register entry.
    ("ledger-prod", "m_haddad", "named", "SELECT;UPDATE", "m.haddad", "iam",
     date(2025, 11, 12), ts(2026, 6, 3, 15, 2)),
    # B: shared DBA login used by the platform team.
    ("ledger-prod", "dba_shared", "shared", "ALL", None, "password", date(2020, 2, 3),
     ts(2026, 9, 14, 2, 40)),
    ("ledger-prod", "reporting_ro", "service", "SELECT", "q.zhang", "password",
     date(2022, 4, 4), ts(2026, 12, 19, 2, 0)),
    ("ledger-prod", "bi_reader", "service", "SELECT", "g.lee", "password", date(2023, 1, 9),
     ts(2026, 12, 18, 7, 0)),
    ("recon-prod", "postgres", "master", "rds_superuser", "p.osei", "password",
     date(2022, 2, 8), None),
    ("recon-prod", "app_recon", "service", "SELECT;INSERT;UPDATE;DELETE", "q.zhang",
     "password", date(2022, 2, 8), ts(2026, 12, 19, 6, 30)),
    ("recon-prod", "q_zhang", "named", "SELECT", "q.zhang", "password", date(2022, 2, 8),
     ts(2026, 10, 2, 11, 15)),
]
DB_REGISTER = [
    ("AWS RDS", "user", "svc-reporting-etl", "Nightly finance extract through the Data API",
     "m.okafor", date(2024, 1, 15)),
    ("AWS RDS", "user", "svc-terraform", "Infrastructure as code for RDS",
     "m.okafor", date(2024, 1, 15)),
    ("AWS RDS", "role", "terraform-execution", "Infrastructure as code for RDS",
     "m.okafor", date(2024, 1, 15)),
    ("Database", "db_user", "ledger-prod/postgres",
     "Master user; credential in Secrets Manager, break-glass only", "l.fischer",
     date(2024, 1, 15)),
    ("Database", "db_user", "ledger-prod/app_ledger", "Ledger API application account",
     "m.okafor", date(2024, 1, 15)),
    ("Database", "db_user", "ledger-prod/p_osei", "Platform engineer: database administration",
     "m.okafor", date(2024, 3, 4)),
    ("Database", "db_user", "ledger-prod/dba_shared", "Platform team DBA access",
     "m.okafor", date(2024, 1, 15)),
    ("Database", "db_user", "recon-prod/postgres",
     "Master user; credential in Secrets Manager, break-glass only", "l.fischer",
     date(2024, 1, 15)),
    ("Database", "db_user", "recon-prod/app_recon", "Reconciliation service account",
     "m.okafor", date(2024, 1, 15)),
]


def generate_ac07(people: list[Person]) -> None:
    by_handle = {p.handle: p for p in people}
    instances = []
    for ident, engine, env, master, iam_auth, exports, group, stream in RDS_INSTANCES:
        rid = "db-" + hashlib.sha256(ident.encode()).hexdigest()[:26].upper()
        d: dict[str, Any] = {
            "DBInstanceIdentifier": ident,
            "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT}:db:{ident}",
            "DbiResourceId": rid, "Engine": engine, "EngineVersion": "15.7",
            "DBInstanceClass": "db.r6g.large", "MasterUsername": master,
            "IAMDatabaseAuthenticationEnabled": iam_auth,
            "DBParameterGroups": [{"DBParameterGroupName": group,
                                   "ParameterApplyStatus": "in-sync"}],
            "TagList": [{"Key": "environment", "Value": env}],
            "StorageEncrypted": True, "DeletionProtection": env == "production"}
        if exports:
            d["EnabledCloudwatchLogsExports"] = exports
        if stream:
            d["ActivityStreamStatus"] = stream
        instances.append(d)
    write("aws/rds/DescribeDBInstances.json", json_bytes([{"DBInstances": instances}]))
    for group, params in PG_PARAMS.items():
        write(f"aws/rds/DescribeDBParameters_{group}.json", json_bytes([{"Parameters": [
            {"ParameterName": k, "ParameterValue": v, "Source": "user", "ApplyType": "static"}
            for k, v in sorted(params.items())]}]))
    rows = [[db, u, t, priv, by_handle[o].email if o else "", auth, c.isoformat(),
             iso(last) if last else ""]
            for db, u, t, priv, o, auth, c, last in DB_ACCOUNTS]
    write("client/db_accounts.csv", csv_bytes(
        ["database", "db_user", "account_type", "privileges", "owner_email", "auth_method",
         "created", "last_login"], rows))
    write("client/db_accounts.csv.meta.yaml", yaml_bytes({
        "report_name": "Database accounts and privileges, production databases",
        "source_system": "PostgreSQL system catalogs pg_roles and pg_auth_members (synthetic)",
        "parameters": {"databases": ["ledger-prod", "recon-prod"],
                       "query": "SELECT r.rolname, r.rolsuper, array_agg(m.rolname) ... "
                                "FROM pg_roles r LEFT JOIN pg_auth_members ...",
                       "run_by": "DBA on call, observed by the auditor over screen share"},
        "generated_by": by_handle["p.osei"].email,
        "generated_at": "2026-12-18T21:00:00+00:00",
        "provided_by": f"Patrick Osei, Cloud Platform Engineer ({by_handle['p.osei'].email})",
    }))


# ---------------------------------------------------------------------------
# AC-09 security and audit logging
# ---------------------------------------------------------------------------

LOG_BUCKET = "kestrel-cloudtrail-logs"
APP_BUCKET = "kestrel-app-logs"
ORG_TRAIL = "org-security-trail"
# AC-09 A: the security trail was stopped for 7h35m during the period.
TRAIL_STOPPED = (ts(2026, 3, 14, 2, 10), ts(2026, 3, 14, 9, 45))


def _trail_arn(name: str, region: str = "us-east-1") -> str:
    return f"arn:aws:cloudtrail:{region}:{ACCOUNT}:trail/{name}"


def generate_ac09() -> None:
    org, app = _trail_arn(ORG_TRAIL), _trail_arn("ledger-api-data-events")
    eu = _trail_arn("eu-sandbox-trail", "eu-west-1")
    trails = [
        {"Name": ORG_TRAIL, "TrailARN": org, "HomeRegion": "us-east-1",
         "S3BucketName": LOG_BUCKET, "S3KeyPrefix": "security",
         "IncludeGlobalServiceEvents": True, "IsMultiRegionTrail": True,
         "IsOrganizationTrail": False, "LogFileValidationEnabled": True,
         "KmsKeyId": f"arn:aws:kms:us-east-1:{ACCOUNT}:key/0f3c9a52-7d1e-4b8a-9c11-5e2d6f7a8b90",
         "CloudWatchLogsLogGroupArn":
             f"arn:aws:logs:us-east-1:{ACCOUNT}:log-group:cloudtrail-security:*",
         "HasCustomEventSelectors": False, "HasInsightSelectors": False},
        {"Name": "ledger-api-data-events", "TrailARN": app, "HomeRegion": "us-east-1",
         "S3BucketName": APP_BUCKET, "IncludeGlobalServiceEvents": False,
         "IsMultiRegionTrail": False, "IsOrganizationTrail": False,
         "LogFileValidationEnabled": False, "HasCustomEventSelectors": True,
         "HasInsightSelectors": False},
    ]
    write("aws/cloudtrail/DescribeTrails.json", json_bytes({"trailList": trails}))
    write("aws/cloudtrail/ListTrails.json", json_bytes([{"Trails": [
        {"TrailARN": org, "Name": ORG_TRAIL, "HomeRegion": "us-east-1"},
        {"TrailARN": app, "Name": "ledger-api-data-events", "HomeRegion": "us-east-1"},
        # Single-region trail homed elsewhere: not returned by DescribeTrails here.
        {"TrailARN": eu, "Name": "eu-sandbox-trail", "HomeRegion": "eu-west-1"}]}]))
    stop, start = TRAIL_STOPPED
    write(f"aws/cloudtrail/GetTrailStatus_{ORG_TRAIL}.json", json_bytes({
        "IsLogging": True, "LatestDeliveryTime": ts(2026, 12, 19, 15, 12),
        "LatestDigestDeliveryTime": ts(2026, 12, 19, 14, 58),
        "StartLoggingTime": start, "StopLoggingTime": stop,
        "LatestDeliveryAttemptTime": "2026-12-19T15:12:00Z",
        "LatestDeliveryAttemptSucceeded": "2026-12-19T15:12:00Z"}))
    write("aws/cloudtrail/GetTrailStatus_ledger-api-data-events.json", json_bytes({
        "IsLogging": True, "LatestDeliveryTime": ts(2026, 12, 19, 15, 20),
        "StartLoggingTime": ts(2023, 3, 1, 12)}))
    write(f"aws/cloudtrail/GetEventSelectors_{ORG_TRAIL}.json", json_bytes({
        "TrailARN": org, "EventSelectors": [
            {"ReadWriteType": "All", "IncludeManagementEvents": True, "DataResources": [],
             "ExcludeManagementEventSources": []}]}))
    write("aws/cloudtrail/GetEventSelectors_ledger-api-data-events.json", json_bytes({
        "TrailARN": app, "AdvancedEventSelectors": [{"Name": "ledger-api S3 objects",
            "FieldSelectors": [{"Field": "eventCategory", "Equals": ["Data"]},
                               {"Field": "resources.type", "Equals": ["AWS::S3::Object"]}]}]}))

    def delivery_policy(bucket: str, extra: list[dict[str, Any]]) -> dict[str, Any]:
        return {"Policy": json.dumps({"Version": "2012-10-17", "Statement": [
            {"Sid": "AWSCloudTrailAclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:GetBucketAcl",
             "Resource": f"arn:aws:s3:::{bucket}"},
            {"Sid": "AWSCloudTrailWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"}, "Action": "s3:PutObject",
             "Resource": f"arn:aws:s3:::{bucket}/*",
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}},
            *extra]}, sort_keys=True)}

    def err(code: str) -> dict[str, Any]:
        return {"Error": {"Code": code, "Message": "synthetic"}}

    # AC-09 C: versioned, but no Object Lock, no MFA delete and no deny on deletion.
    # D passes: logs move to Glacier after 90 days and expire after 7 years.
    s3 = {
        LOG_BUCKET: {
            "GetBucketPolicy": delivery_policy(LOG_BUCKET, [
                {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*",
                 "Action": "s3:*", "Resource": [f"arn:aws:s3:::{LOG_BUCKET}",
                                                f"arn:aws:s3:::{LOG_BUCKET}/*"],
                 "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]),
            "GetBucketVersioning": {"Status": "Enabled", "MFADelete": "Disabled"},
            "GetObjectLockConfiguration": err("ObjectLockConfigurationNotFoundError"),
            "GetBucketLifecycleConfiguration": {"Rules": [
                {"ID": "archive-then-expire", "Status": "Enabled",
                 "Filter": {"Prefix": "security/"},
                 "Transitions": [{"Days": 90, "StorageClass": "GLACIER"}],
                 "Expiration": {"Days": 2555},
                 "NoncurrentVersionExpiration": {"NoncurrentDays": 30}}]},
        },
        APP_BUCKET: {
            "GetBucketPolicy": delivery_policy(APP_BUCKET, []),
            "GetBucketVersioning": {},
            "GetObjectLockConfiguration": err("ObjectLockConfigurationNotFoundError"),
            "GetBucketLifecycleConfiguration": {"Rules": [
                {"ID": "expire-30", "Status": "Enabled", "Filter": {"Prefix": ""},
                 "Expiration": {"Days": 30}}]},
        },
    }
    for bucket, ops in s3.items():
        for op, body in ops.items():
            write(f"aws/s3/{op}_{bucket}.json", json_bytes(body))

    res = [("AWS::CloudTrail::Trail", org)]
    events = [
        _event("StopLogging", "cloudtrail.amazonaws.com", stop, "p.osei", False, res,
               {"name": org}),
        _event("StartLogging", "cloudtrail.amazonaws.com", start, "p.osei", False, res,
               {"name": org}),
        _event("PutEventSelectors", "cloudtrail.amazonaws.com", ts(2026, 6, 1, 14), "w.chen",
               False, [("AWS::CloudTrail::Trail", app)], {"trailName": app}),
        _event("DescribeTrails", "cloudtrail.amazonaws.com", ts(2026, 12, 19, 15, 30),
               "ITGC-Audit-ReadOnly", True, [], {"includeShadowTrails": True}),
    ]
    events.sort(key=lambda e: e["EventTime"], reverse=True)
    write("aws/cloudtrail/LookupEvents_EventSource_cloudtrail.amazonaws.com.json",
          json_bytes([page("Events", events, "LookupEvents-cloudtrail")]))


# ---------------------------------------------------------------------------
# CM-03 branch protection and deployment configuration
# ---------------------------------------------------------------------------


def generate_cm03() -> None:
    def resp(status: int, body: Any) -> bytes:
        return json_bytes({"status": status, "body": body})

    not_protected = {"message": "Branch not protected",
                     "documentation_url": "https://docs.github.com/rest/branches/branch-protection"
                                          "#get-branch-protection", "status": "404"}
    # ledger-api: protected by a repository ruleset. CM-03 A: approvals are not dismissed
    # when new commits are pushed (the gap behind CM-02's stale approval on #442).
    src = {"ruleset_source_type": "Repository", "ruleset_source": f"{GITHUB_ORG}/ledger-api",
           "ruleset_id": 4101}
    rules = [
        {"type": "deletion"},
        {"type": "non_fast_forward"},
        {"type": "pull_request", "parameters": {
            "required_approving_review_count": 1, "dismiss_stale_reviews_on_push": False,
            "require_code_owner_review": False, "require_last_push_approval": False,
            "required_review_thread_resolution": False}},
        {"type": "required_status_checks", "parameters": {
            "strict_required_status_checks_policy": True,
            "required_status_checks": [{"context": "ci/build"}, {"context": "ci/test"}]}},
    ]
    write("github/repos_ledger-api_branches_main_protection.json", resp(404, not_protected))
    write("github/repos_ledger-api_rules_branches_main.json",
          resp(200, [{**r, **src} for r in rules]))
    write("github/repos_ledger-api_rulesets.json", resp(200, [
        {"id": 4101, "name": "main protection", "target": "branch", "source_type": "Repository",
         "source": f"{GITHUB_ORG}/ledger-api", "enforcement": "active"}]))
    write("github/repos_ledger-api_rulesets_4101.json", resp(200, {
        "id": 4101, "name": "main protection", "target": "branch", "source_type": "Repository",
        "source": f"{GITHUB_ORG}/ledger-api", "enforcement": "active", "bypass_actors": [],
        "current_user_can_bypass": "never",
        "conditions": {"ref_name": {"include": ["~DEFAULT_BRANCH"], "exclude": []}},
        "rules": rules, "created_at": "2024-02-01T10:00:00Z",
        "updated_at": "2024-02-01T10:00:00Z"}))
    # recon-service: classic protection. CM-03 B: not enforced for administrators, and the
    # org audit log shows the override used for the 2026-06-18 direct push.
    write("github/repos_recon-service_branches_main_protection.json", resp(200, {
        "url": f"https://api.github.com/repos/{GITHUB_ORG}/recon-service/branches/main/"
               "protection",
        "required_status_checks": {"strict": False, "contexts": ["ci"],
                                   "checks": [{"context": "ci", "app_id": 15368}]},
        "enforce_admins": {"enabled": False},
        "required_pull_request_reviews": {
            "dismiss_stale_reviews": True, "require_code_owner_reviews": False,
            "required_approving_review_count": 1, "require_last_push_approval": False},
        "required_linear_history": {"enabled": True},
        "allow_force_pushes": {"enabled": False}, "allow_deletions": {"enabled": False},
        "required_conversation_resolution": {"enabled": False}}))
    write("github/repos_recon-service_rules_branches_main.json", resp(200, []))
    write("github/repos_recon-service_rulesets.json", resp(200, []))


# ---------------------------------------------------------------------------
# OP-01 backup monitoring
# ---------------------------------------------------------------------------
# One daily plan rule backs up the two production databases and, from 2026-02-02, the
# finance exports bucket. The sample is drawn from run keys ("<resource> <due>"), which
# do not depend on job outcomes, so the generator computes the seed 20261219 sample and
# plants conditions inside and outside it.

BACKUP_PLAN_ID = "3f1c9a7e-5b2d-4e8f-a6c1-9d0e7b4f2a18"
BACKUP_RULE_ID = "b7e4d2a9-1c6f-4a3e-8d5b-2f9c0e1a7b64"
BACKUP_VAULT = "finance-prod-vault"
BACKUP_RESOURCES = {
    "ledger-prod": (f"arn:aws:rds:us-east-1:{ACCOUNT}:db:ledger-prod", "RDS"),
    "recon-prod": (f"arn:aws:rds:us-east-1:{ACCOUNT}:db:recon-prod", "RDS"),
    "kestrel-finance-exports": ("arn:aws:s3:::kestrel-finance-exports", "S3"),
}
BACKUP_SELECTIONS = [  # (id, name, created, resources)
    ("c2a8e5f1-7d3b-4c9a-b1e6-0f4d8a2c7e95", "finance-databases", ts(2024, 6, 3, 14, 20),
     ["ledger-prod", "recon-prod"]),
    ("e9d1b4c7-2a6f-4e8b-9c3d-5a7f1e0b8d26", "finance-exports", ts(2026, 2, 2, 10, 15),
     ["kestrel-finance-exports"]),
]
BACKUP_ON_DEMAND = ("ledger-prod", ts(2026, 4, 11, 21, 30))  # before the PostgreSQL upgrade


def _job_id(*parts: Any) -> str:
    h = _sha("backup-job", *parts).upper()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"


def generate_op01(by_handle: dict[str, Person]) -> tuple[list[dict[str, Any]], list[list[Any]]]:
    from itgc.controls.op01_backup_monitoring.control import run_key
    from itgc.engine.models import Occurrence
    from itgc.engine.sampling import select_sample

    period_start, period_end = ts(2025, 10, 1, 0), ts(2026, 9, 30, 23, 59)
    history_end = ts(2026, 12, 18, 23, 59)  # client history runs to the day before extraction
    dues: dict[str, list[datetime]] = {}
    for _sid, _n, created, names in BACKUP_SELECTIONS:
        for name in names:
            first = max(period_start, created)
            d = datetime(first.year, first.month, first.day, 5, 0, tzinfo=UTC)
            if d < first:
                d += timedelta(days=1)
            out = []
            while d <= CAPTURED_AT:
                out.append(d)
                d += timedelta(days=1)
            dues[name] = out
    od_name, od_at = BACKUP_ON_DEMAND
    keys = [run_key(BACKUP_RESOURCES[n][0], d) for n, ds in dues.items() for d in ds
            if d <= period_end]
    keys.append(f"{od_name} on-demand {od_at:%Y-%m-%d %H:%M}")
    sample = select_sample([Occurrence(k, k) for k in keys], required_size=20, seed=20261219,
                           control_id="OP-01")
    sampled = sorted(i.occurrence.key for i in sample.items)

    def pick(name: str, n: int = 0, inside: bool = True) -> str:
        pool = [k for k in (sampled if inside else sorted(set(keys) - set(sampled)))
                if k.startswith(name + " ") and "on-demand" not in k
                and "2025-10-0" not in k and "2026-09-2" not in k]
        return pool[n]

    def due_of(key: str) -> datetime:
        return datetime.strptime(key.rsplit(" ", 2)[-2] + " " + key.rsplit(" ", 1)[-1],
                                 "%Y-%m-%d %H:%M").replace(tzinfo=UTC)

    # OP-01 A, in the sample: recon-prod snapshot failed and nobody raised an incident.
    fail_no_ticket = pick("recon-prod")
    # Not an exception, in the sample: ledger-prod failed, ticketed, resolved next day.
    fail_resolved = pick("ledger-prod")
    # OP-01 A, in the sample: no job started at all for a ledger-prod run (missed).
    missed = pick("ledger-prod", 1)
    # Not an exception: the exports backup failed and AWS Backup retried it in the window.
    retried = next((k for k in sampled if k.startswith("kestrel-finance-exports ")),
                   pick("kestrel-finance-exports", 0, inside=False))
    # OP-01 B, outside the sample: PARTIAL exports backup, incident resolved 6 days later.
    late = next(k for k in sorted(set(keys) - set(sampled))
                if k.startswith("kestrel-finance-exports ") and due_of(k).weekday() == 3
                and due_of(k) > ts(2026, 5, 1) and k != retried)

    jobs: list[dict[str, Any]] = []

    def job(name: str, created: datetime, state: str, minutes: int, message: str = "",
            scheduled: bool = True) -> dict[str, Any]:
        arn, rtype = BACKUP_RESOURCES[name]
        j: dict[str, Any] = {
            "BackupJobId": _job_id(name, created.isoformat()), "BackupVaultName": BACKUP_VAULT,
            "BackupVaultArn": f"arn:aws:backup:us-east-1:{ACCOUNT}:backup-vault:{BACKUP_VAULT}",
            "ResourceArn": arn, "ResourceType": rtype, "ResourceName": name,
            "CreationDate": created, "State": state,
            "IamRoleArn": f"arn:aws:iam::{ACCOUNT}:role/service-role/AWSBackupDefaultServiceRole",
            "PercentDone": "100.0" if state == "COMPLETED" else "0.0",
            "BackupType": "", "StartBy": created + timedelta(minutes=60),
        }
        if state not in ("RUNNING", "CREATED"):
            j["CompletionDate"] = created + timedelta(minutes=minutes)
        if state == "COMPLETED":
            jid = j["BackupJobId"].lower()
            j["RecoveryPointArn"] = (
                f"arn:aws:rds:us-east-1:{ACCOUNT}:snapshot:awsbackup:job-{jid}"
                if rtype == "RDS" else
                f"arn:aws:backup:us-east-1:{ACCOUNT}:recovery-point:{name}-{created:%Y%m%d%H%M}")
        if message:
            j["StatusMessage"] = message
        if scheduled:
            j["CreatedBy"] = {
                "BackupPlanId": BACKUP_PLAN_ID,
                "BackupPlanArn": f"arn:aws:backup:us-east-1:{ACCOUNT}:backup-plan:"
                                 f"{BACKUP_PLAN_ID}",
                "BackupPlanVersion": "ZjQ2NDUzOWQtNmI4Ny00YTAxLWIyZDAtYjY2YjQ3MGU2YmQ3",
                "BackupRuleId": BACKUP_RULE_ID}
        jobs.append(j)
        return j

    for name, ds in dues.items():
        arn = BACKUP_RESOURCES[name][0]
        for i, d in enumerate(ds):
            key = run_key(arn, d)
            start = d + timedelta(minutes=2 + (i * 7) % 8)
            mins = 14 if name.startswith("kestrel") else 22 + (i * 5) % 19
            if key == missed:
                continue
            if key == fail_no_ticket:
                job(name, start, "FAILED", 3, "Backup job failed because the DB instance "
                    "recon-prod is in storage-optimization state and a snapshot cannot be "
                    "created.")
            elif key == fail_resolved:
                fail_resolved_job = job(name, start, "FAILED", 4, "Insufficient privileges to "
                                        "perform this action: kms:CreateGrant on the vault key.")
            elif key == retried:
                job(name, start, "FAILED", 2, "An internal error occurred. Please retry.")
                job(name, start + timedelta(minutes=35), "COMPLETED", mins)
            elif key == late:
                late_job = job(name, start, "PARTIAL", 18, "Some objects could not be "
                               "backed up: AccessDenied on prefix month-end/.")
            else:
                job(name, start, "COMPLETED", mins)
    job(od_name, od_at, "COMPLETED", 31, scheduled=False)
    jobs.sort(key=lambda j: j["CreationDate"])

    def report_row(j: dict[str, Any]) -> list[Any]:
        by = j.get("CreatedBy") or {}
        return [j["BackupJobId"], j["State"], j.get("StatusMessage", ""), j["ResourceArn"],
                j["ResourceType"], j["BackupVaultName"], by.get("BackupPlanId", ""),
                by.get("BackupRuleId", ""), iso(j["CreationDate"]), iso(j.get("CompletionDate")),
                j.get("RecoveryPointArn", "")]

    write("client/backup_job_report.csv", csv_bytes(
        ["backup_job_id", "state", "status_message", "resource_arn", "resource_type",
         "backup_vault_name", "backup_plan_id", "backup_rule_id", "creation_date",
         "completion_date", "recovery_point_arn"],
        [report_row(j) for j in jobs if j["CreationDate"] <= history_end]))
    write("client/backup_job_report.csv.meta.yaml", yaml_bytes({
        "report_name": "Backup job history (AWS Backup Audit Manager daily backup job reports, "
                       "combined)",
        "source_system": "AWS Backup Audit Manager report plan finance-backup-jobs, delivered to "
                         "s3://kestrel-backup-reports (synthetic)",
        "parameters": {"report_plan": "finance-backup-jobs", "created_from": "2025-10-01",
                       "created_to": "2026-12-18", "timezone": "UTC"},
        "generated_by": f"priya.osei@{DOMAIN}",
        "generated_at": "2026-12-18T21:05:00+00:00",
        "provided_by": f"Priya Osei, Cloud Platform Lead (priya.osei@{DOMAIN})",
    }))
    recent = [j for j in jobs if j["CreationDate"] >= CAPTURED_AT - timedelta(days=30)]
    write("aws/backup/ListBackupJobs.json",
          json_bytes([page("BackupJobs", list(reversed(recent)), "ListBackupJobs")]))

    plan_arn = f"arn:aws:backup:us-east-1:{ACCOUNT}:backup-plan:{BACKUP_PLAN_ID}"
    write("aws/backup/ListBackupPlans.json", json_bytes([page("BackupPlansList", [{
        "BackupPlanArn": plan_arn, "BackupPlanId": BACKUP_PLAN_ID,
        "BackupPlanName": "finance-prod-daily", "CreationDate": ts(2024, 6, 3, 14, 5),
        "VersionId": "ZjQ2NDUzOWQtNmI4Ny00YTAxLWIyZDAtYjY2YjQ3MGU2YmQ3",
        "LastExecutionDate": ts(2026, 12, 19, 5, 3)}], "ListBackupPlans")]))
    write(f"aws/backup/GetBackupPlan_{BACKUP_PLAN_ID}.json", json_bytes({
        "BackupPlan": {"BackupPlanName": "finance-prod-daily", "Rules": [{
            "RuleName": "daily-0500-35d", "TargetBackupVaultName": BACKUP_VAULT,
            "ScheduleExpression": "cron(0 5 ? * * *)", "ScheduleExpressionTimezone": "Etc/UTC",
            "StartWindowMinutes": 60, "CompletionWindowMinutes": 480,
            "Lifecycle": {"DeleteAfterDays": 35}, "RuleId": BACKUP_RULE_ID}]},
        "BackupPlanId": BACKUP_PLAN_ID, "BackupPlanArn": plan_arn,
        "VersionId": "ZjQ2NDUzOWQtNmI4Ny00YTAxLWIyZDAtYjY2YjQ3MGU2YmQ3",
        "CreationDate": ts(2024, 6, 3, 14, 5)}))
    write(f"aws/backup/ListBackupSelections_{BACKUP_PLAN_ID}.json", json_bytes([page(
        "BackupSelectionsList", [
            {"SelectionId": sid, "SelectionName": n, "BackupPlanId": BACKUP_PLAN_ID,
             "CreationDate": created,
             "IamRoleArn": f"arn:aws:iam::{ACCOUNT}:role/service-role/"
                           "AWSBackupDefaultServiceRole"}
            for sid, n, created, _r in BACKUP_SELECTIONS], "ListBackupSelections")]))
    for sid, n, created, names in BACKUP_SELECTIONS:
        write(f"aws/backup/GetBackupSelection_{BACKUP_PLAN_ID}_{sid}.json", json_bytes({
            "BackupSelection": {
                "SelectionName": n,
                "IamRoleArn": f"arn:aws:iam::{ACCOUNT}:role/service-role/"
                              "AWSBackupDefaultServiceRole",
                "Resources": [BACKUP_RESOURCES[x][0] for x in names], "ListOfTags": [],
                "NotResources": [], "Conditions": {"StringEquals": [], "StringNotEquals": [],
                                                   "StringLike": [], "StringNotLike": []}},
            "SelectionId": sid, "BackupPlanId": BACKUP_PLAN_ID, "CreationDate": created}))

    events = [
        _event("CreateBackupSelection", "backup.amazonaws.com", BACKUP_SELECTIONS[1][2],
               "p.osei", False, [], {"backupPlanId": BACKUP_PLAN_ID,
                                     "backupSelection": {"selectionName": "finance-exports"}}),
        _event("ListBackupJobs", "backup.amazonaws.com", ts(2026, 12, 19, 15, 30),
               "ITGC-Audit-ReadOnly", True, [], {}),
    ]
    events.sort(key=lambda e: e["EventTime"], reverse=True)
    write("aws/cloudtrail/LookupEvents_EventSource_backup.amazonaws.com.json",
          json_bytes([page("Events", events, "LookupEvents-backup")]))

    # Incidents (shared with OP-03 and OP-05).
    def mail(h: str) -> str:
        return by_handle[h].email

    fr = fail_resolved_job["CreationDate"]
    lt = late_job["CreationDate"]
    incidents = [
        ["INC-3061", "Backup job failed for ledger-prod: KMS grant denied", "Backup", "P2",
         "AWS Backup", fail_resolved_job["BackupJobId"], iso(fr + timedelta(minutes=48)),
         iso(fr + timedelta(days=1, hours=5)), "Closed",
         "Vault key policy change removed the backup role's grant; policy restored and an "
         "on-time backup confirmed.", mail("p.osei"), mail("p.osei")],
        ["INC-3094", "Partial backup of kestrel-finance-exports (AccessDenied)", "Backup", "P3",
         "AWS Backup", "kestrel-finance-exports", iso(lt + timedelta(hours=3)),
         iso(lt + timedelta(days=6, hours=2)), "Closed",
         "Bucket policy on month-end/ denied the backup role; policy corrected.",
         mail("p.osei"), mail("p.osei")],
        ["INC-3088", "Bank statement import rejecting files with a byte-order mark",
         "Application", "P1", "ledger-api", "CHG-2014", iso(ts(2026, 2, 13, 8, 40)),
         iso(ts(2026, 2, 13, 16, 10)), "Closed",
         "Upstream bank added a UTF-8 BOM; parser fixed under emergency change CHG-2014.",
         mail("q.zhang"), mail("w.chen")],
        ["INC-3107", "Trial balance export timing out at month end", "Application", "P2",
         "recon-service", "CHG-2050", iso(ts(2026, 5, 26, 9, 5)), iso(ts(2026, 5, 26, 19, 0)),
         "Closed", "Unpaginated query exceeded the gateway timeout; export paginated.",
         mail("q.zhang"), mail("q.zhang")],
    ]
    print(f"  OP-01 sample {len(sampled)} of {len(keys)} runs; planted: no ticket "
          f"{fail_no_ticket}, resolved {fail_resolved}, missed {missed}, retried {retried}, "
          f"late {late}")
    return jobs, incidents



# ---------------------------------------------------------------------------
# OP-02 backup restore testing
# ---------------------------------------------------------------------------
# Policy: one restore test per backed-up resource per quarter. Required tests are keyed
# "<resource> <window start> to <window end>"; the generator computes the seed 20261219
# sample (quarterly: 2) and places the planted conditions inside or outside it.


def generate_op02(by_handle: dict[str, Person], backup_jobs: list[dict[str, Any]]
                  ) -> list[list[Any]]:
    from itgc.config import AuditPeriod
    from itgc.controls.op02_restore_testing.control import window_key, windows
    from itgc.engine.models import Occurrence
    from itgc.engine.sampling import select_sample

    period = AuditPeriod.model_validate({"start": "2025-10-01", "end": "2026-09-30",
                                         "label": "FY2026"})
    required: list[tuple[str, str, tuple[date, date]]] = []  # (key, name, window)
    for _sid, _n, created, names in BACKUP_SELECTIONS:
        for name in names:
            for w in windows(period, 3):
                if w[0] >= created.date():
                    required.append((window_key(BACKUP_RESOURCES[name][0], w), name, w))
    sample = select_sample([Occurrence(k, k) for k, _n, _w in required], required_size=2,
                           seed=20261219, control_id="OP-02")
    sampled = sorted(i.occurrence.key for i in sample.items)
    outside = [k for k, _n, _w in sorted(required) if k not in sampled]
    untested, retested = sampled[0], sampled[1]           # A exception; pass after retest
    contradicted = next(k for k in outside if k.startswith("recon-prod"))  # B
    self_reviewed = next(k for k in outside if k.startswith("ledger-prod"))  # B

    completed = {(j["ResourceName"], j["CreationDate"].date()): j for j in backup_jobs
                 if j["State"] == "COMPLETED" and j.get("CreatedBy")}
    tester, reviewer = by_handle["r.dubois"].email, by_handle["m.okafor"].email
    restores: list[dict[str, Any]] = []
    log: list[list[Any]] = []
    incidents: list[list[Any]] = []

    def weekday_on_or_after(d: date) -> date:
        while d.weekday() > 3:  # Monday to Thursday, so a review fits in the same week
            d += timedelta(days=1)
        return d

    def restore(name: str, day: date, status: str, message: str = "") -> dict[str, Any]:
        rp = completed[(name, day - timedelta(days=1))]
        when = datetime(day.year, day.month, day.day, 14, 0, tzinfo=UTC)
        rtype = BACKUP_RESOURCES[name][1]
        j: dict[str, Any] = {
            "AccountId": ACCOUNT, "RestoreJobId": _job_id("restore", name, when.isoformat()),
            "RecoveryPointArn": rp["RecoveryPointArn"], "CreationDate": when,
            "CompletionDate": when + timedelta(minutes=15 if rtype == "S3" else 41),
            "Status": status, "PercentDone": "100.00%" if status == "COMPLETED" else "0.00%",
            "IamRoleArn": f"arn:aws:iam::{ACCOUNT}:role/service-role/"
                          "AWSBackupDefaultServiceRole",
            "ResourceType": rtype,
        }
        if status == "COMPLETED":
            j["CreatedResourceArn"] = (
                f"arn:aws:rds:us-east-1:{ACCOUNT}:db:{name}-rt-{day:%Y%m%d}" if rtype == "RDS"
                else f"arn:aws:s3:::{name}-restore-test")
        if message:
            j["StatusMessage"] = message
        restores.append(j)
        return j

    def entry(name: str, day: date, j: dict[str, Any], result: str, *,
              reviewed_by: str | None = None, issue: str = "") -> None:
        rtype = BACKUP_RESOURCES[name][1]
        what = (f"Restored to a scratch instance; row counts of all {name} tables and the "
                "control totals agreed to production as at the backup time"
                if rtype == "RDS" else "Restored to a scratch bucket; object count and SHA-256 "
                "checksums of month-end/ agreed to the source")
        log.append([f"RT-{len(log) + 101}", BACKUP_RESOURCES[name][0], j["RecoveryPointArn"],
                    j["RestoreJobId"], day.isoformat(), tester, result,
                    what if result == "Pass" else "Restore did not complete; not validated",
                    reviewed_by or reviewer, (day + timedelta(days=1)).isoformat(), issue])

    for key, name, w in required:
        day = weekday_on_or_after(w[0] + timedelta(days=44))
        if key == untested:
            continue  # OP-02 A: no restore test of this resource in the window
        if key == retested:  # Not an exception: failed, ticketed, retested in the window
            msg = (f"The DB parameter group {name}-pg15-custom does not exist in the target "
                   "account." if BACKUP_RESOURCES[name][1] == "RDS"
                   else "Access denied writing to the restore bucket.")
            bad = restore(name, day, "FAILED", msg)
            entry(name, day, bad, "Fail", issue="INC-3112")
            when = bad["CreationDate"]
            incidents.append([
                "INC-3112", f"Restore test of {name} failed", "Backup", "P3", "AWS Backup",
                bad["RestoreJobId"], iso(when + timedelta(hours=1)),
                iso(when + timedelta(days=5, hours=2)), "Closed",
                "Restore plan referenced a deleted parameter group; restore plan updated.",
                tester, by_handle["p.osei"].email])
            day = weekday_on_or_after(day + timedelta(days=6))
            entry(name, day, restore(name, day, "COMPLETED"), "Pass")
        elif key == contradicted:  # OP-02 B: log says Pass, AWS Backup says FAILED
            entry(name, day, restore(name, day, "FAILED", "Restore failed: insufficient "
                                     "storage in the target subnet group."), "Pass")
        elif key == self_reviewed:  # OP-02 B: tester reviewed their own test
            entry(name, day, restore(name, day, "COMPLETED"), "Pass", reviewed_by=tester)
        else:
            entry(name, day, restore(name, day, "COMPLETED"), "Pass")

    # After the period: the FY2027 Q1 test of ledger-prod (not in the population).
    entry("ledger-prod", date(2026, 11, 12), restore("ledger-prod", date(2026, 11, 12),
                                                     "COMPLETED"), "Pass")
    # An operational restore, not a test: tied to an incident (IPE-OP02-02 explains it).
    op = restore("kestrel-finance-exports", date(2026, 7, 22), "COMPLETED")
    incidents.append([
        "INC-3118", "Month-end export files deleted in error; restore from backup", "Backup",
        "P2", "AWS Backup", op["RestoreJobId"], iso(op["CreationDate"] - timedelta(hours=2)),
        iso(op["CompletionDate"] + timedelta(hours=1)), "Closed",
        "Cleanup script ran against the wrong prefix; script fixed and files restored.",
        by_handle["q.zhang"].email, by_handle["p.osei"].email])

    restores.sort(key=lambda j: j["CreationDate"], reverse=True)
    write("aws/backup/ListRestoreJobs.json",
          json_bytes([page("RestoreJobs", restores, "ListRestoreJobs")]))
    log.sort(key=lambda r: r[0])
    write("client/restore_test_log.csv", csv_bytes(
        ["test_id", "resource_arn", "recovery_point_arn", "restore_job_id", "test_date",
         "performed_by_email", "result", "validation_performed", "reviewed_by_email",
         "reviewed_at", "issue_ref"], log))
    write("client/restore_test_log.csv.meta.yaml", yaml_bytes({
        "report_name": "Backup restore test log",
        "source_system": "IT Operations restore test register (synthetic)",
        "parameters": {"tested_from": "2025-10-01", "tested_to": "2026-12-18"},
        "generated_by": f"marcus.okafor@{DOMAIN}",
        "generated_at": "2026-12-18T20:20:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }))
    print(f"  OP-02 sample {sampled} of {len(required)}; contradicted {contradicted}, "
          f"self-reviewed {self_reviewed}")
    return incidents


# ---------------------------------------------------------------------------
# OP-03 job and batch monitoring
# ---------------------------------------------------------------------------
# Three EventBridge schedule rules start Step Functions state machines. The generator
# builds every due run, computes the seed 20261219 sample (recurring: 25), and places the
# planted failures inside or outside it. Reruns attach to the failed run and do not change
# the population, so the sample is stable.

JOB_MACHINES = {  # name: created
    "gl-nightly-batch": ts(2024, 3, 11, 16, 20),
    "ar-invoice-sync": ts(2024, 9, 2, 11, 5),
    "accruals-posting": ts(2026, 1, 15, 10, 2),
}
JOB_RULES = [  # (rule, schedule, state machine, description, minutes)
    ("gl-nightly-close", "cron(30 2 * * ? *)", "gl-nightly-batch",
     "Nightly general ledger batch: subledger postings and FX revaluation", 46),
    ("ar-invoice-sync", "cron(0 6-20/2 ? * MON-FRI *)", "ar-invoice-sync",
     "Invoice sync from the billing platform to accounts receivable", 4),
    ("month-end-accruals", "cron(0 6 1 * ? *)", "accruals-posting",
     "Month-end accrual postings", 12),
]
AR_DISABLED = (ts(2026, 8, 3, 9, 12), ts(2026, 8, 7, 17, 40))  # billing platform cutover
# OP-04 changes that do not stop runs (OP-03 rebuilds the schedule around them):
MONTH_END_RESCHEDULE = (ts(2026, 6, 10, 11, 20), "cron(0 4 1 * ? *)")  # (when, old schedule)
GL_TARGET_CHANGE = ts(2026, 4, 22, 15, 40)  # new FX feed passed as input; same state machine
GL_PAUSE = (ts(2026, 9, 14, 14, 0), ts(2026, 9, 14, 14, 25))  # no ticket; no run missed
AD_HOC = ("accruals-posting", ts(2026, 4, 2, 15, 10))  # manual re-post after a correction


def generate_op03(by_handle: dict[str, Person]) -> list[list[Any]]:
    from itgc.controls._shared.schedules import cron_times
    from itgc.controls.op03_job_monitoring.control import run_key
    from itgc.engine.models import Occurrence
    from itgc.engine.sampling import select_sample

    period_start, period_end = ts(2025, 10, 1, 0), ts(2026, 9, 30, 23, 59)
    history_end = ts(2026, 12, 18, 23, 59)
    sm_arn = {n: f"arn:aws:states:us-east-1:{ACCOUNT}:stateMachine:{n}" for n in JOB_MACHINES}

    def uuid(*parts: Any) -> str:
        h = _sha("sfn", *parts)
        return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:32]}"

    dues: list[tuple[str, str, datetime]] = []  # (rule, machine, due) to the capture date
    for rule, sched, sm, _d, _m in JOB_RULES:
        since = max(period_start, JOB_MACHINES[sm])
        if rule == "month-end-accruals":  # rescheduled from 04:00 to 06:00 on 10 June
            when, old = MONTH_END_RESCHEDULE
            times = [d for d in cron_times(old, since, when) if d < when] + \
                cron_times(sched, when, CAPTURED_AT)
        else:
            times = cron_times(sched, since, CAPTURED_AT)
        for due in times:
            if rule == "ar-invoice-sync" and AR_DISABLED[0] <= due < AR_DISABLED[1]:
                continue
            dues.append((rule, sm, due))
    keys = [run_key(r, d) for r, _sm, d in dues if d <= period_end]
    keys.append(f"{AD_HOC[0]} ad hoc {AD_HOC[1]:%Y-%m-%d %H:%M}")
    sample = select_sample([Occurrence(k, k) for k in keys], required_size=25,
                           seed=20261219, control_id="OP-03")
    sampled = sorted(i.occurrence.key for i in sample.items)
    no_ticket = next(k for k in sampled if k.startswith("ar-invoice-sync"))
    gl = [k for k in sampled if k.startswith("gl-nightly-close")]
    resolved_ok = gl[0]
    missed = gl[1] if len(gl) > 1 else next(
        k for k in sampled if k.startswith("ar-invoice-sync") and k != no_ticket)
    late = next(k for k in (f"gl-nightly-close 2026-03-{d:02d} 02:30" for d in range(6, 28))
                if k not in sampled and date.fromisoformat(k.split()[1]).weekday() == 4)
    timed_out = next(k for k in (f"ar-invoice-sync 2026-06-{d:02d} 14:00" for d in range(9, 30))
                     if k in keys and k not in sampled)
    minutes = {r: m for r, _s, _sm, _d, m in JOB_RULES}

    execs: list[dict[str, Any]] = []

    def execution(sm: str, start: datetime, status: str, mins: float, name: str | None = None,
                  error: str = "", cause: str = "") -> dict[str, Any]:
        name = name or uuid(sm, start.isoformat())
        e: dict[str, Any] = {
            "executionArn": f"arn:aws:states:us-east-1:{ACCOUNT}:execution:{sm}:{name}",
            "stateMachineArn": sm_arn[sm], "name": name, "status": status,
            "startDate": start, "stopDate": start + timedelta(minutes=mins),
            "_error": error, "_cause": cause}
        execs.append(e)
        return e

    incidents: list[list[Any]] = []

    def mail(h: str) -> str:
        return by_handle[h].email

    for rule, sm, due in dues:
        k = run_key(rule, due)
        start = due + timedelta(seconds=int(_sha("start", k)[:2], 16) % 40 + 1)
        mins = minutes[rule] * (0.8 + (int(_sha("dur", k)[:2], 16) % 40) / 100)
        if k == no_ticket:  # OP-03 A: failed, no incident (the next run worked)
            execution(sm, start, "FAILED", 2.5, error="States.TaskFailed",
                      cause="SFTP connection reset by ar-gateway.kestrelledger.example")
        elif k == resolved_ok:  # Not an exception: ticketed, rerun and resolved same day
            bad = execution(sm, start, "FAILED", 31, error="Lambda.Unknown",
                            cause="post-subledger exceeded the GL API rate limit")
            rerun = execution(sm, due + timedelta(hours=2, minutes=5), "SUCCEEDED", 44,
                              name=f"rerun-{due:%Y%m%d}")
            incidents.append([
                "INC-3071", f"Nightly GL batch failed {due:%Y-%m-%d}", "Batch job", "P2",
                "Step Functions", bad["name"], iso(bad["stopDate"] + timedelta(minutes=12)),
                iso(rerun["stopDate"] + timedelta(minutes=20)), "Closed",
                "GL API rate limit lowered by the vendor; batch concurrency reduced and rerun.",
                mail("p.osei"), mail("p.osei")])
        elif k == missed:  # Not an exception: missed run identified and rerun
            rerun = execution(sm, due + timedelta(hours=1, minutes=50), "SUCCEEDED",
                              minutes[rule], name=f"manual-{due:%Y%m%d-%H%M}")
            incidents.append([
                "INC-3079", f"{rule} did not start at {due:%H:%M} UTC", "Batch job", "P2",
                "EventBridge", rule, iso(due + timedelta(minutes=40)),
                iso(rerun["stopDate"] + timedelta(minutes=15)), "Closed",
                "Rule target role was rotated without the states:StartExecution permission; "
                "permission restored and the run started manually.", mail("p.osei"),
                mail("p.osei")])
        elif k == late:  # OP-03 B: incident resolved 3 business days after the failure
            bad = execution(sm, start, "FAILED", 18, error="States.TaskFailed",
                            cause="FX rate feed returned no rates for the run date")
            rerun = execution(sm, due + timedelta(days=5, hours=8), "SUCCEEDED", 47,
                              name=f"rerun-{due:%Y%m%d}")
            incidents.append([
                "INC-3101", f"Nightly GL batch failed {due:%Y-%m-%d}: no FX rates",
                "Batch job", "P3", "Step Functions", bad["name"],
                iso(bad["stopDate"] + timedelta(hours=5)),
                iso(rerun["stopDate"] + timedelta(minutes=30)), "Closed",
                "FX provider outage; revaluation rerun once rates were published.",
                mail("p.osei"), mail("p.osei")])
        elif k == timed_out:  # Not an exception: timed out, ticketed, rerun within SLA
            bad = execution(sm, start, "TIMED_OUT", 30, error="States.Timeout")
            rerun = execution(sm, due + timedelta(minutes=50), "SUCCEEDED", 5,
                              name=f"rerun-{due:%Y%m%d-%H%M}")
            incidents.append([
                "INC-3115", f"Invoice sync timed out {due:%Y-%m-%d %H:%M}", "Batch job", "P3",
                "Step Functions", bad["name"], iso(bad["stopDate"] + timedelta(minutes=5)),
                iso(rerun["stopDate"] + timedelta(minutes=10)), "Closed",
                "Billing platform API slow during its maintenance window; rerun succeeded.",
                mail("p.osei"), mail("p.osei")])
        else:
            execution(sm, start, "SUCCEEDED", mins)
    execution(AD_HOC[0], AD_HOC[1], "SUCCEEDED", 11, name="manual-repost-20260402")
    execs.sort(key=lambda e: e["startDate"])

    write("client/job_execution_history.csv", csv_bytes(
        ["execution_arn", "state_machine_arn", "name", "status", "start_date", "stop_date",
         "error", "cause"],
        [[e["executionArn"], e["stateMachineArn"], e["name"], e["status"], iso(e["startDate"]),
          iso(e["stopDate"]), e["_error"], e["_cause"]]
         for e in execs if e["startDate"] <= history_end]))
    write("client/job_execution_history.csv.meta.yaml", yaml_bytes({
        "report_name": "Step Functions execution history, all state machines",
        "source_system": "Execution status events archived to the operations data lake "
                         "(synthetic)",
        "parameters": {"started_from": "2025-10-01", "started_to": "2026-12-18",
                       "state_machines": "all", "timezone": "UTC"},
        "generated_by": f"patrick.osei@{DOMAIN}",
        "generated_at": "2026-12-18T20:25:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }))

    since = CAPTURED_AT - timedelta(days=90)
    for sm in JOB_MACHINES:
        recent = [{k: v for k, v in e.items() if not k.startswith("_")} for e in execs
                  if e["stateMachineArn"] == sm_arn[sm] and e["stopDate"] >= since
                  and e["startDate"] <= CAPTURED_AT]
        recent.sort(key=lambda e: e["startDate"], reverse=True)
        write(f"aws/stepfunctions/ListExecutions_{sm}.json",
              json_bytes([page("executions", recent, f"ListExecutions-{sm}")]))
    write("aws/stepfunctions/ListStateMachines.json", json_bytes([page("stateMachines", [
        {"stateMachineArn": sm_arn[n], "name": n, "type": "STANDARD", "creationDate": c}
        for n, c in JOB_MACHINES.items()], "ListStateMachines")]))
    role = f"arn:aws:iam::{ACCOUNT}:role/eventbridge-start-jobs"
    rules: list[dict[str, Any]] = [
        {"Name": r, "Arn": f"arn:aws:events:us-east-1:{ACCOUNT}:rule/{r}",
         "ScheduleExpression": sched, "State": "ENABLED", "Description": d,
         "EventBusName": "default"} for r, sched, _sm, d, _m in JOB_RULES]
    rules.append({"Name": "guardduty-findings-to-sns",
                  "Arn": f"arn:aws:events:us-east-1:{ACCOUNT}:rule/guardduty-findings-to-sns",
                  "EventPattern": '{"source":["aws.guardduty"]}', "State": "ENABLED",
                  "Description": "Route GuardDuty findings to the security topic",
                  "EventBusName": "default"})
    rules.sort(key=lambda r: r["Name"])
    write("aws/events/ListRules.json", json_bytes([page("Rules", rules, "ListRules")]))
    for r, _sched, sm, _d, _m in JOB_RULES:
        write(f"aws/events/ListTargetsByRule_{r}.json", json_bytes([page("Targets", [
            {"Id": f"{sm}-target", "Arn": sm_arn[sm], "RoleArn": role}],
            f"ListTargetsByRule-{r}")]))

    rule_res = [("AWS::Events::Rule", "month-end-accruals")]
    gl_res = [("AWS::Events::Rule", "gl-nightly-close")]
    events = [
        _event("PutRule", "events.amazonaws.com", ts(2026, 1, 15, 10, 9), "p.osei", False,
               rule_res, {"name": "month-end-accruals",
                          "scheduleExpression": MONTH_END_RESCHEDULE[1], "state": "ENABLED"}),
        _event("PutRule", "events.amazonaws.com", MONTH_END_RESCHEDULE[0], "p.osei", False,
               rule_res, {"name": "month-end-accruals",
                          "scheduleExpression": "cron(0 6 1 * ? *)", "state": "ENABLED"}),
        _event("PutTargets", "events.amazonaws.com", GL_TARGET_CHANGE, "p.osei", False,
               gl_res, {"rule": "gl-nightly-close", "targets": [
                   {"id": "gl-nightly-batch-target", "arn": sm_arn["gl-nightly-batch"],
                    "input": '{"fxFeed":"ecb-v2"}'}]}),
        _event("DisableRule", "events.amazonaws.com", GL_PAUSE[0], "r.dubois", False, gl_res,
               {"name": "gl-nightly-close"}),
        _event("EnableRule", "events.amazonaws.com", GL_PAUSE[1], "r.dubois", False, gl_res,
               {"name": "gl-nightly-close"}),
        _event("PutTargets", "events.amazonaws.com", ts(2026, 1, 15, 10, 10), "p.osei", False,
               rule_res, {"rule": "month-end-accruals",
                          "targets": [{"id": "accruals-posting-target",
                                       "arn": sm_arn["accruals-posting"]}]}),
        _event("DisableRule", "events.amazonaws.com", AR_DISABLED[0], "p.osei", False,
               [("AWS::Events::Rule", "ar-invoice-sync")], {"name": "ar-invoice-sync"}),
        _event("EnableRule", "events.amazonaws.com", AR_DISABLED[1], "p.osei", False,
               [("AWS::Events::Rule", "ar-invoice-sync")], {"name": "ar-invoice-sync"}),
        _event("ListRules", "events.amazonaws.com", ts(2026, 12, 19, 15, 30),
               "ITGC-Audit-ReadOnly", True, [], {}),
    ]
    events.sort(key=lambda e: e["EventTime"], reverse=True)
    write("aws/cloudtrail/LookupEvents_EventSource_events.amazonaws.com.json",
          json_bytes([page("Events", events, "LookupEvents-events")]))
    print(f"  OP-03 sample {len(sampled)} of {len(keys)} runs; planted: no ticket {no_ticket}, "
          f"resolved {resolved_ok}, missed {missed}, late {late}, timed out {timed_out}")
    return incidents


# ---------------------------------------------------------------------------
# OP-05 incident and problem management
# ---------------------------------------------------------------------------
# Fills every unused number from INC-3040 to INC-3130 around the incidents the OP-01 to
# OP-03 generators wrote, so the numbering has no gaps (IPE-OP05-02). Fillers carry no
# related_ref, so they never link to a backup or job failure. The generator computes the
# seed 20261219 sample (recurring: 25) and plants conditions inside or outside it.

INCIDENT_TEMPLATES = [  # (title, category, system)
    ("Journal import rejected a file with an unknown account", "Application", "ledger-api"),
    ("Ledger API response time above 2 seconds", "Application", "ledger-api"),
    ("Trial balance report missing a cost centre", "Application", "ledger-api"),
    ("Reconciliation match rule skipped intercompany lines", "Application", "recon-service"),
    ("Reconciliation dashboard not loading", "Application", "recon-service"),
    ("Invoices delayed in the billing platform export", "Interface", "Billing platform"),
    ("Credit notes missing customer reference", "Application", "Billing platform"),
    ("Bank statement file arrived late", "Interface", "Bank feed"),
    ("Bank feed rejected a file with a duplicate sequence number", "Interface", "Bank feed"),
    ("Shared mailbox not receiving mail", "End user", "Corporate email"),
    ("Laptop encryption agent not reporting", "End user", "Laptop fleet"),
    ("Office Wi-Fi intermittent on floor 3", "Infrastructure", "Office network"),
    ("Marketing site contact form failing", "Application", "Marketing site"),
]
INCIDENT_RCA = {
    "ledger-api": "Validation rule deployed without the new account range; rule corrected.",
    "recon-service": "Match rule configuration drifted from the approved version; restored.",
    "Billing platform": "Vendor API rate limit reached during month-end volume.",
    "Bank feed": "Bank changed its file delivery window without notice.",
}
INCIDENT_CANCELLED = {3077: "Duplicate of an existing incident",
                      3109: "False alarm: monitoring threshold misconfigured"}


def generate_op05(by_handle: dict[str, Person], existing: list[list[Any]]) -> list[list[Any]]:
    from itgc.engine.models import Occurrence
    from itgc.engine.sampling import select_sample

    first, last = ts(2025, 7, 3, 9), ts(2026, 12, 14, 9)
    taken = {r[0] for r in existing}
    staff = ["p.osei", "r.dubois", "q.zhang", "w.chen"]
    financial = {"ledger-api", "recon-service", "Billing platform", "Bank feed"}
    rows: dict[str, list[Any]] = {}
    for n in range(3040, 3131):
        iid = f"INC-{n}"
        if iid in taken:
            continue
        h = int(_sha("incident", n)[:8], 16)
        opened = first + (last - first) * ((n - 3040) / 90) + timedelta(hours=h % 8,
                                                                        minutes=h % 60)
        while opened.weekday() >= 5:
            opened += timedelta(days=1)
        title, category, system = INCIDENT_TEMPLATES[h % len(INCIDENT_TEMPLATES)]
        prio = ["P1", "P2", "P2", "P3", "P3", "P3", "P4", "P4", "P4", "P3"][(h >> 8) % 10]
        if system not in financial and prio in ("P1", "P2"):
            prio = "P3"
        hours = {"P1": 3, "P2": 20, "P3": 44, "P4": 70}[prio]
        resolved = opened + timedelta(hours=hours)
        while resolved.weekday() >= 5:
            resolved += timedelta(days=1)
        rca = INCIDENT_RCA.get(system, "") if prio in ("P1", "P2") or h % 3 == 0 else ""
        reporter, assignee = staff[h % 4], staff[(h >> 4) % 4]
        status = "Closed"
        if n in INCIDENT_CANCELLED:
            title, status, resolved, rca = INCIDENT_CANCELLED[n], "Cancelled", None, ""
        rows[iid] = [iid, title, category, prio, system, "", iso(opened),
                     iso(resolved) if resolved else "", status, rca, by_handle[reporter].email,
                     by_handle[assignee].email]

    # Population: opened in the period, financial system, not cancelled (OP-05 scope).
    in_scope = financial | {"AWS Backup", "Step Functions", "EventBridge"}
    p_start, p_end = ts(2025, 10, 1, 0), ts(2026, 9, 30, 23, 59)
    keys = [r[0] for r in [*existing, *rows.values()]
            if r[4] in in_scope and r[8] != "Cancelled"
            and p_start <= datetime.fromisoformat(r[6]) <= p_end]
    sample = select_sample([Occurrence(k, k) for k in keys], required_size=25,
                           seed=20261219, control_id="OP-05")
    sampled = sorted(i.occurrence.key for i in sample.items)
    fillers_in = [k for k in sampled if k in rows]
    fillers_out = [k for k in sorted(keys) if k in rows and k not in sampled]
    no_rca, late = fillers_in[0], fillers_in[1]
    still_open, unprioritized = fillers_out[3], fillers_out[-4]

    r = rows[no_rca]  # OP-05 C: P1 with no root cause
    r[3], r[9] = "P1", ""
    r[7] = iso(datetime.fromisoformat(r[6]) + timedelta(hours=5))
    r = rows[late]  # OP-05 B: P2 resolved after 6 business days (SLA 3)
    r[3] = "P2"
    opened = datetime.fromisoformat(r[6])
    r[7] = iso(opened + timedelta(days=8 if opened.weekday() < 2 else 9, hours=2))
    r[9] = INCIDENT_RCA.get(r[4], "Configuration error; corrected.")
    r = rows[still_open]  # OP-05 B: still open at extraction
    r[3], r[7], r[8] = "P3", "", "In Progress"
    r = rows[unprioritized]  # OP-05 A: no priority and no assignee
    r[3], r[11] = "", ""
    print(f"  OP-05 sample {len(sampled)} of {len(keys)} incidents; planted: no root cause "
          f"{no_rca}, late {late}, open {still_open}, unprioritized {unprioritized}")
    return list(rows.values())


# ---------------------------------------------------------------------------
# SD-01 new system implementation
# ---------------------------------------------------------------------------
# GitHub releases of the production repositories and the client's project and release
# register. Six implementations are in the population, so all are tested.

GH_RELEASES = {  # repo: [(tag, published, author handle, draft/prerelease flag)]
    "ledger-api": [("v2.0.0", ts(2025, 6, 9, 14)), ("v2.3.0", ts(2025, 8, 18, 15)),
                   ("v3.0.0", ts(2025, 11, 17, 13)), ("v3.1.0", ts(2026, 1, 12, 14)),
                   ("v3.2.0", ts(2026, 3, 2, 15)), ("v4.0.0", ts(2026, 6, 15, 13)),
                   ("v4.1.0", ts(2026, 8, 3, 14)), ("v5.0.0", ts(2026, 9, 8, 16)),
                   ("v5.1.0-rc.1", ts(2026, 10, 20, 11)), ("v5.1.0", ts(2026, 11, 9, 14))],
    "recon-service": [("v1.4.0", ts(2025, 9, 15, 14)), ("v2.0.0", ts(2026, 3, 23, 13)),
                      ("v2.1.0", ts(2026, 5, 11, 15)), ("v3.0.0", ts(2026, 7, 20, 13)),
                      ("v3.0.1", ts(2026, 7, 27, 10))],
}


def generate_sd01(by_handle: dict[str, Person]) -> None:
    author = {"ledger-api": "w.chen", "recon-service": "q.zhang"}
    for repo, rels in GH_RELEASES.items():
        items = []
        for tag, when in sorted(rels, key=lambda r: r[1], reverse=True):
            login = by_handle[author[repo]].github
            items.append({
                "id": int(_sha("release", repo, tag)[:8], 16), "tag_name": tag, "name": tag,
                "draft": False, "prerelease": "-" in tag, "target_commitish": "main",
                "created_at": _gh_time(when - timedelta(minutes=20)),
                "published_at": _gh_time(when),
                "author": {"login": login, "id": int(_sha(login)[:7], 16), "type": "User"},
                "html_url": f"https://github.com/{GITHUB_ORG}/{repo}/releases/tag/{tag}"})
        write(f"github/repos_{repo}_releases.json", json_bytes([items]))

    def m(h: str) -> str:
        return by_handle[h].email if h in by_handle else f"{h}@{DOMAIN}"

    d = date.fromisoformat
    rows = [  # id, system, repo, version, type, status, go-live, uat, uat at, approver,
        #       approved at, conversion, validator, validated at, ref
        ["REL-100", "ledger-api", "ledger-api", "2.0.0", "Major release", "Live", d("2025-06-09"),
         "grace.lee", d("2025-06-04"), "marcus.okafor", d("2025-06-05"), "No", "", None, ""],
        ["REL-101", "ledger-api", "ledger-api", "3.0.0", "Major release", "Live",
         d("2025-11-17"), "grace.lee", d("2025-11-12"), "marcus.okafor", d("2025-11-13"), "No",
         "", None, ""],
        ["REL-102", "Billing platform", "", "", "New system", "Live", d("2026-02-02"),
         "hannah.kim", d("2026-01-27"), "priya.raman", d("2026-01-29"), "Yes", "vera.horvat",
         d("2026-01-31"), "MIG-201"],
        # SD-01 A: UAT signed off by an engineer, not the business
        ["REL-103", "recon-service", "recon-service", "2.0.0", "Major release", "Live",
         d("2026-03-23"), "maya.haddad", d("2026-03-19"), "marcus.okafor", d("2026-03-20"),
         "No", "", None, ""],
        # SD-01 C: ledger schema conversion validated three days after go-live
        ["REL-104", "ledger-api", "ledger-api", "4.0.0", "Major release", "Live",
         d("2026-06-15"), "grace.lee", d("2026-06-10"), "priya.raman", d("2026-06-11"), "Yes",
         "hannah.kim", d("2026-06-18"), "MIG-202"],
        # SD-01 B: recorded as minor; go-live approved two days after go-live
        ["REL-105", "recon-service", "recon-service", "3.0.0", "Minor release", "Live",
         d("2026-07-20"), "vera.horvat", d("2026-07-15"), "marcus.okafor", d("2026-07-22"),
         "No", "", None, ""],
        ["REL-106", "Expense management", "", "", "New system", "Cancelled", d("2026-05-04"),
         "", None, "", None, "No", "", None, ""],
        ["REL-107", "ledger-api", "ledger-api", "3.1.0", "Minor release", "Live",
         d("2026-01-12"), "", None, "marcus.okafor", d("2026-01-09"), "No", "", None, ""],
        ["REL-108", "ledger-api", "ledger-api", "5.1.0", "Minor release", "Live",
         d("2026-11-09"), "", None, "marcus.okafor", d("2026-11-05"), "No", "", None, ""],
    ]  # ledger-api v5.0.0 (2026-09-08) is deliberately missing: SD-01 A, B and C
    out = []
    for r in rows:
        out.append([r[0], r[1], r[2], r[3], r[4], r[5], r[6].isoformat(),
                    m(r[7]) if r[7] else "", r[8].isoformat() if r[8] else "",
                    m(r[9]) if r[9] else "", r[10].isoformat() if r[10] else "", r[11],
                    m(r[12]) if r[12] else "", r[13].isoformat() if r[13] else "", r[14]])
    write("client/release_register.csv", csv_bytes(
        ["release_id", "system", "repository", "version", "release_type", "status",
         "go_live_date", "uat_signed_off_by_email", "uat_signed_off_at",
         "go_live_approved_by_email", "go_live_approved_at", "data_conversion",
         "conversion_validated_by_email", "conversion_validated_at", "conversion_ref"], out))
    write("client/release_register.csv.meta.yaml", yaml_bytes({
        "report_name": "Project and release register",
        "source_system": "PMO project portfolio tracker (synthetic)",
        "parameters": {"go_live_from": "2025-01-01", "go_live_to": "2026-12-18",
                       "statuses": "all"},
        "generated_by": f"marcus.okafor@{DOMAIN}",
        "generated_at": "2026-12-18T20:30:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }))


# ---------------------------------------------------------------------------
# SD-02 data migration and conversion
# ---------------------------------------------------------------------------
# A migration log with the client's figures, and the source and target extract files
# they come from, so the tool can re-perform every count, control total and hash total.


def generate_sd02(by_handle: dict[str, Person]) -> None:
    from decimal import Decimal

    def amount(*parts: Any, lo: int = -50000, hi: int = 250000) -> Decimal:
        n = int(_sha("amount", *parts)[:10], 16)
        return Decimal(lo + n % (hi - lo)) + Decimal(n % 100) / 100

    def mail(h: str) -> str:
        return f"{h}@{DOMAIN}"

    log: list[list[Any]] = []

    def entity(mid: str, rel: str, name: str, ent: str, run: datetime, src_sys: str,
               tgt_sys: str, header: list[str], source: list[list[Any]],
               target: list[list[Any]], total_field: str, hash_field: str,
               rejected: list[list[Any]] | None = None, why: str = "",
               people: tuple[str, str, date, str, date] = ("", "", date.min, "", date.min)
               ) -> None:
        folder = f"migrations/{mid}"
        for side, rows in (("source", source), ("target", target)):
            write(f"client/{folder}/{ent}_{side}.csv", csv_bytes(header, rows))
        ti, hi = header.index(total_field), header.index(hash_field)

        def tot(rows: list[list[Any]], i: int) -> Decimal:
            return sum((Decimal(str(r[i])) for r in rows), Decimal(0))
        rej = rejected or []
        _, rec_by, rec_at, sig_by, sig_at = people
        log.append([mid, rel, name, ent, iso(run), "Completed", src_sys, tgt_sys,
                    len(source), len(target), len(rej), total_field, f"{tot(source, ti):.2f}",
                    f"{tot(target, ti):.2f}", f"{tot(rej, ti):.2f}", hash_field,
                    tot(source, hi), tot(target, hi), tot(rej, hi) if rej else "", why,
                    f"{folder}/{ent}_source.csv", f"{folder}/{ent}_target.csv",
                    mail(rec_by), rec_at.isoformat(), mail(sig_by), sig_at.isoformat()])

    # MIG-201: billing platform go-live (REL-102). Reconciles; independent sign-off.
    ok = ("", "vera.horvat", date(2026, 1, 30), "grace.lee", date(2026, 1, 31))
    customers = [[100001 + i, f"Customer {i + 1:04d}", amount("cust", i, lo=0, hi=50000)]
                 for i in range(412)]
    entity("MIG-201", "REL-102", "Billing platform: customers, open invoices, price list",
           "customers", ts(2026, 1, 29, 18), "Legacy billing (InvoiceHub)", "Billing platform",
           ["customer_no", "name", "credit_limit"], customers, customers, "credit_limit",
           "customer_no", people=ok)
    invoices = [[5000001 + i, 100001 + i % 412, amount("inv", i, lo=50, hi=90000)]
                for i in range(1906)]
    for i in (733, 1520):  # credit balances: migrated as credit notes, not invoices
        invoices[i][2] = -invoices[i][2]
    rejected = [invoices[733], invoices[1520]]
    entity("MIG-201", "REL-102", "Billing platform: customers, open invoices, price list",
           "open_invoices", ts(2026, 1, 29, 19), "Legacy billing (InvoiceHub)",
           "Billing platform", ["invoice_no", "customer_no", "amount"], invoices,
           [r for r in invoices if r not in rejected], "amount", "invoice_no", rejected,
           "2 invoices with credit balances loaded as credit notes (CN-0001, CN-0002) "
           "instead of open invoices", people=ok)
    prices = [[700001 + i, amount("sku", i, lo=5, hi=4000)] for i in range(88)]
    entity("MIG-201", "REL-102", "Billing platform: customers, open invoices, price list",
           "price_list", ts(2026, 1, 29, 19, 30), "Legacy billing (InvoiceHub)",
           "Billing platform", ["sku_no", "price"], prices, prices, "price", "sku_no",
           people=ok)

    # MIG-202: ledger 4.0 schema conversion (REL-104). SD-02 B: one balance changed by
    # 1,250.00; SD-02 C: reconciled and signed off by the same person, after go-live.
    same = ("", "hannah.kim", date(2026, 6, 14), "hannah.kim", date(2026, 6, 18))
    balances = [[400000 + i * 10, f"CC{i % 37:03d}", amount("bal", i)] for i in range(2340)]
    changed = [list(r) for r in balances]
    changed[1187][2] = changed[1187][2] - Decimal("1250.00")
    entity("MIG-202", "REL-104", "Ledger 4.0: balances and journal history", "gl_balances",
           ts(2026, 6, 13, 20), "ledger-api 3.x (PostgreSQL 13)",
           "ledger-api 4.0 (PostgreSQL 16)", ["account_no", "cost_centre", "balance"],
           balances, changed, "balance", "account_no", people=same)
    journals = [[9000001 + i, amount("jnl", i, lo=-90000, hi=90000)] for i in range(1840)]
    entity("MIG-202", "REL-104", "Ledger 4.0: balances and journal history",
           "journal_history", ts(2026, 6, 13, 22), "ledger-api 3.x (PostgreSQL 13)",
           "ledger-api 4.0 (PostgreSQL 16)", ["journal_no", "amount"], journals, journals,
           "amount", "journal_no", people=same)

    # MIG-203: historical bank statement load, no release. SD-02 A and B: 12 lines lost.
    lines = [[30000001 + i, amount("stmt", i, lo=-20000, hi=60000)] for i in range(1280)]
    lost = set(range(640, 652))
    entity("MIG-203", "", "Bank statement archive load into recon-service",
           "bank_statement_lines", ts(2026, 8, 10, 21), "Bank archive (SFTP files)",
           "recon-service", ["line_no", "amount"], lines,
           [r for i, r in enumerate(lines) if i not in lost], "amount", "line_no",
           people=("", "remy.dubois", date(2026, 8, 11), "grace.lee", date(2026, 8, 12)))

    # MIG-200: before the period (REL-100); no extracts kept.
    log.insert(0, ["MIG-200", "REL-100", "Chart of accounts reload", "accounts",
                   iso(ts(2025, 6, 7, 18)), "Completed", "ledger-api 1.x", "ledger-api 2.0",
                   312, 312, 0, "opening_balance", "0.00", "0.00", "0.00", "", "", "", "", "",
                   "", "", mail("grace.lee"), "2025-06-07", mail("priya.raman"), "2025-06-08"])
    write("client/migration_log.csv", csv_bytes(
        ["migration_id", "release_id", "migration_name", "entity", "run_at", "status",
         "source_system", "target_system", "source_record_count", "target_record_count",
         "rejected_record_count", "total_field", "source_control_total",
         "target_control_total", "rejected_control_total", "hash_field", "source_hash_total",
         "target_hash_total", "rejected_hash_total", "rejection_explanation",
         "source_extract", "target_extract", "reconciled_by_email", "reconciled_at",
         "signed_off_by_email", "signed_off_at"], log))
    write("client/migration_log.csv.meta.yaml", yaml_bytes({
        "report_name": "Data migration reconciliation log",
        "source_system": "Finance systems migration workbook (synthetic)",
        "parameters": {"run_from": "2025-01-01", "run_to": "2026-12-18"},
        "generated_by": f"grace.lee@{DOMAIN}",
        "generated_at": "2026-12-18T20:35:00+00:00",
        "provided_by": f"Grace Lee, Controller (grace.lee@{DOMAIN})",
    }))

def write_incidents(incidents: list[list[Any]]) -> None:
    incidents.sort(key=lambda r: r[0])
    write("client/incidents.csv", csv_bytes(
        ["incident_id", "title", "category", "priority", "system", "related_ref", "opened_at",
         "resolved_at", "status", "root_cause", "reported_by_email", "assigned_to_email"],
        incidents))
    write("client/incidents.csv.meta.yaml", yaml_bytes({
        "report_name": "IT incidents, all categories and statuses",
        "source_system": "IT service management tool, INC project (synthetic)",
        "parameters": {"project": "INC", "opened_from": "2025-07-01",
                       "opened_to": "2026-12-18", "statuses": "all", "timezone": "UTC"},
        "generated_by": f"marcus.okafor@{DOMAIN}",
        "generated_at": "2026-12-18T20:15:00+00:00",
        "provided_by": f"Marcus Okafor, IT Manager (marcus.okafor@{DOMAIN})",
    }))


if __name__ == "__main__":
    generate()
