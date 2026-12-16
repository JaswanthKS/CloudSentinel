from __future__ import annotations

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.checks.cloudfront import scan_cloudfront
from cloudsentinel.checks.cloudtrail import scan_cloudtrail
from cloudsentinel.checks.config import scan_config
from cloudsentinel.checks.rds import scan_rds
from cloudsentinel.checks.rotation import scan_kms, scan_secrets
from cloudsentinel.checks.ec2 import (
    scan_ebs_default, scan_instances, scan_security_groups, scan_volumes, scan_vpc_controls,
)
from cloudsentinel.checks.guardduty import scan_guardduty
from cloudsentinel.checks.iam import scan_iam, scan_password_policy
from cloudsentinel.checks.lambda_checks import scan_lambda
from cloudsentinel.checks.s3 import scan_s3
from cloudsentinel.checks.securityhub import scan_securityhub
from cloudsentinel.models import ScanReport


def run_scan(profile: str | None = None, region: str | None = None, key_age_days: int = 90) -> ScanReport:
    session = boto3.Session(profile_name=profile, region_name=region)
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    report = ScanReport.start(account_id=identity.get("Account", "unknown"))

    scan_region = region or session.region_name or "us-east-1"

    # A scan module uses read APIs only. Permission failures are recorded in report.errors.
    try:
        scan_s3(session.client("s3"), report)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("s3", "initialize", exc.__class__.__name__)

    try:
        iam = session.client("iam")
        scan_password_policy(iam, report)
        scan_iam(iam, report, key_age_days=key_age_days)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("iam", "initialize", exc.__class__.__name__)

    try:
        scan_cloudfront(session.client("cloudfront"), report)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("cloudfront", "initialize", exc.__class__.__name__)

    try:
        scan_lambda(session.client("lambda", region_name=scan_region), report, region=scan_region)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("lambda", "initialize", exc.__class__.__name__)

    try:
        scan_cloudtrail(session.client("cloudtrail", region_name=scan_region), report, region=scan_region)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("cloudtrail", "initialize", exc.__class__.__name__)

    try:
        scan_guardduty(session.client("guardduty", region_name=scan_region), report, region=scan_region)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("guardduty", "initialize", exc.__class__.__name__)

    try:
        scan_securityhub(session.client("securityhub", region_name=scan_region), report, region=scan_region)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("securityhub", "initialize", exc.__class__.__name__)

    try:
        ec2 = session.client("ec2", region_name=scan_region)
        scan_ebs_default(ec2, report, scan_region)
        scan_security_groups(ec2, report, region=scan_region)
        scan_instances(ec2, report, region=scan_region)
        scan_volumes(ec2, report, region=scan_region)
        scan_vpc_controls(ec2, report, region=scan_region)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("ec2", "initialize", exc.__class__.__name__)

    for service, scan in (
        ("rds", scan_rds), ("kms", scan_kms),
        ("secretsmanager", scan_secrets), ("config", scan_config),
    ):
        try:
            client = session.client(service, region_name=scan_region)
        except (BotoCoreError, ClientError) as exc:
            report.add_error(service, "initialize", type(exc).__name__)
            continue
        scan(client, report, scan_region)

    return report
