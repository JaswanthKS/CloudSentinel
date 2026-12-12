from __future__ import annotations

from botocore.exceptions import ClientError

from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def scan_cloudtrail(client, report: ScanReport, region: str) -> None:
    """Inspect CloudTrail coverage represented in the selected region."""
    try:
        trails = client.describe_trails(includeShadowTrails=True).get("trailList", [])
    except ClientError as exc:
        report.add_error("cloudtrail", "DescribeTrails", _error_code(exc))
        return

    if not trails:
        report.findings.append(Finding(
            "CLOUDTRAIL_NO_TRAIL", "No CloudTrail trail was found", "HIGH", "account", region,
            "No trail, including shadow trails for multi-region trails, was returned for this region.",
            "Configure a trail that captures management events. Review organization-level and multi-region trail coverage before treating this as a gap.",
            {"region_checked": region}, ["CIS AWS Foundations"],
        ))
        return

    for trail in trails:
        name = trail.get("Name", "unknown")
        arn = trail.get("TrailARN", name)
        multi_region = trail.get("IsMultiRegionTrail", False)
        if multi_region:
            report.add_pass("CLOUDTRAIL_MULTI_REGION", "CloudTrail trail covers multiple regions", arn)
        else:
            report.findings.append(Finding(
                "CLOUDTRAIL_MULTI_REGION", "CloudTrail trail is limited to one region", "MEDIUM", arn, region,
                "This trail is not configured as a multi-region trail.",
                "Use a multi-region trail when the account requires consistent management-event coverage across regions.",
                {"trail_name": name}, ["CIS AWS Foundations"],
            ))

        if trail.get("LogFileValidationEnabled", False):
            report.add_pass("CLOUDTRAIL_LOG_VALIDATION", "CloudTrail log-file validation is enabled", arn)
        else:
            report.findings.append(Finding(
                "CLOUDTRAIL_LOG_VALIDATION", "CloudTrail log-file validation is disabled", "MEDIUM", arn, region,
                "CloudTrail log-file integrity validation is not enabled for this trail.",
                "Enable log-file validation when integrity verification is part of the audit requirements.",
                {"trail_name": name}, ["CIS AWS Foundations"],
            ))

        try:
            status = client.get_trail_status(Name=arn)
            if status.get("IsLogging", False):
                report.add_pass("CLOUDTRAIL_LOGGING", "CloudTrail trail is actively logging", arn)
            else:
                report.findings.append(Finding(
                    "CLOUDTRAIL_LOGGING", "CloudTrail trail is not actively logging", "HIGH", arn, region,
                    "The trail exists but is not currently logging events.",
                    "Start logging after reviewing trail destinations and required event selectors.",
                    {"trail_name": name, "latest_delivery_error": status.get("LatestDeliveryError")},
                    ["CIS AWS Foundations"],
                ))
        except ClientError as exc:
            report.add_error("cloudtrail", f"GetTrailStatus:{name}", _error_code(exc))
