from __future__ import annotations

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.checks.common import check
from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: BotoCoreError | ClientError) -> str:
    if not isinstance(exc, ClientError):
        return type(exc).__name__
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def scan_s3(s3, report: ScanReport) -> None:
    """Inspect S3 bucket controls. This function only calls read APIs."""
    try:
        pages = s3.get_paginator("list_buckets").paginate(PaginationConfig={"PageSize": 1000})
        buckets = [bucket for page in pages for bucket in page.get("Buckets", [])]
    except (BotoCoreError, ClientError) as exc:
        report.add_error("s3", "ListBuckets", _error_code(exc))
        return

    for bucket in buckets:
        name = bucket["Name"]
        region = "unknown"
        try:
            location = s3.get_bucket_location(Bucket=name).get("LocationConstraint")
            region = "eu-west-1" if location == "EU" else location or "us-east-1"
        except (BotoCoreError, ClientError) as exc:
            report.add_error("s3", f"GetBucketLocation:{name}", _error_code(exc))

        _bucket_controls(s3, report, name, region)
        try:
            config = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            enabled = all(config.get(key, False) for key in (
                "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"
            ))
            if enabled:
                report.add_pass("S3_PUBLIC_ACCESS_BLOCK", "All bucket public-access blocks enabled", name)
            else:
                report.findings.append(Finding(
                    "S3_PUBLIC_ACCESS_BLOCK", "S3 public access block is incomplete", "HIGH", name, region,
                    "One or more bucket-level S3 Block Public Access controls are disabled.",
                    "Enable all four bucket-level Block Public Access settings after reviewing intended access.",
                    {k: bool(config.get(k, False)) for k in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")},
                    ["CIS AWS Foundations"],
                ))
        except (BotoCoreError, ClientError) as exc:
            code = _error_code(exc)
            if code in {"NoSuchPublicAccessBlockConfiguration", "NoSuchPublicAccessBlockConfigurationException"}:
                report.findings.append(Finding(
                    "S3_PUBLIC_ACCESS_BLOCK", "S3 public access block is not configured", "HIGH", name, region,
                    "No bucket-level Block Public Access configuration was returned.",
                    "Review the bucket's intended use and configure all four Block Public Access settings.",
                    {"aws_error": code}, ["CIS AWS Foundations"],
                ))
            else:
                report.add_error("s3", f"GetPublicAccessBlock:{name}", code)

        try:
            status = s3.get_bucket_policy_status(Bucket=name).get("PolicyStatus", {}).get("IsPublic", False)
            if status:
                report.findings.append(Finding(
                    "S3_POLICY_PUBLIC", "S3 bucket policy allows public access", "CRITICAL", name, region,
                    "AWS reports that the bucket policy is public. Verify that this exposure is intentional.",
                    "Review the bucket policy and restrict access to the required principals and CloudFront distribution, if applicable.",
                    {"is_public": True}, ["AWS Foundational Security Best Practices", "CIS AWS Foundations"],
                ))
            else:
                report.add_pass("S3_POLICY_PUBLIC", "Bucket policy is not classified as public", name)
        except (BotoCoreError, ClientError) as exc:
            code = _error_code(exc)
            if code in {"NoSuchBucketPolicy", "NoSuchBucketPolicyException"}:
                report.add_pass("S3_POLICY_PUBLIC", "No bucket policy is attached", name)
            else:
                report.add_error("s3", f"GetBucketPolicyStatus:{name}", code)

        try:
            s3.get_bucket_encryption(Bucket=name)
            report.add_pass("S3_ENCRYPTION", "Default bucket encryption is configured", name)
        except (BotoCoreError, ClientError) as exc:
            code = _error_code(exc)
            if code in {"ServerSideEncryptionConfigurationNotFoundError", "NoSuchEncryptionConfiguration"}:
                report.findings.append(Finding(
                    "S3_ENCRYPTION", "S3 default encryption is not configured", "MEDIUM", name, region,
                    "The bucket did not return a default server-side encryption configuration.",
                    "Configure default server-side encryption appropriate for the data and key-management requirements.",
                    {"aws_error": code}, ["CIS AWS Foundations"],
                ))
            else:
                report.add_error("s3", f"GetBucketEncryption:{name}", code)

        try:
            status = s3.get_bucket_versioning(Bucket=name).get("Status")
            if status == "Enabled":
                report.add_pass("S3_VERSIONING", "Bucket versioning is enabled", name)
            else:
                report.findings.append(Finding(
                    "S3_VERSIONING", "S3 bucket versioning is not enabled", "LOW", name, region,
                    "Bucket versioning is not enabled. Versioning can help recover from accidental overwrites and deletions.",
                    "Enable versioning where recovery requirements and storage costs support it.",
                    {"status": status or "Disabled"}, ["CIS AWS Foundations"],
                ))
        except (BotoCoreError, ClientError) as exc:
            report.add_error("s3", f"GetBucketVersioning:{name}", _error_code(exc))


def _bucket_controls(s3, report, name, region):
    try:
        result = s3.get_bucket_ownership_controls(Bucket=name)
        rules = result.get("OwnershipControls", {}).get("Rules", [])
    except (BotoCoreError, ClientError) as exc:
        if _error_code(exc) != "OwnershipControlsNotFoundError":
            report.add_error("s3", f"GetBucketOwnershipControls:{name}", _error_code(exc))
            rules = None
        else:
            rules = []
    if rules is not None:
        enforced = any(r.get("ObjectOwnership") == "BucketOwnerEnforced" for r in rules)
        check(report, "S3_OWNER_ENFORCED", name, region, enforced,
              "S3 bucket owner enforced object ownership", "LOW",
              "Review ACL dependencies before switching to bucket owner enforced ownership.",
              owner_enforced=enforced)
    try:
        logging = "LoggingEnabled" in s3.get_bucket_logging(Bucket=name)
    except (BotoCoreError, ClientError) as exc:
        report.add_error("s3", f"GetBucketLogging:{name}", _error_code(exc))
    else:
        check(report, "S3_ACCESS_LOGGING", name, region, logging,
              "S3 server access logging", "LOW",
              "Review audit coverage, including CloudTrail data events and log destination buckets.",
              logging_enabled=logging)
