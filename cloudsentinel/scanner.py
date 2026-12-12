from __future__ import annotations

import boto3
from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.checks.iam import scan_iam
from cloudsentinel.checks.s3 import scan_s3
from cloudsentinel.models import ScanReport


def run_scan(profile: str | None = None, region: str | None = None, key_age_days: int = 90) -> ScanReport:
    session = boto3.Session(profile_name=profile, region_name=region)
    sts = session.client("sts")
    identity = sts.get_caller_identity()
    report = ScanReport.start(account_id=identity.get("Account", "unknown"))

    # A scan module uses read APIs only. Permission failures are recorded in report.errors.
    try:
        scan_s3(session.client("s3"), report)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("s3", "initialize", exc.__class__.__name__)

    try:
        scan_iam(session.client("iam"), report, key_age_days=key_age_days)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("iam", "initialize", exc.__class__.__name__)

    return report
