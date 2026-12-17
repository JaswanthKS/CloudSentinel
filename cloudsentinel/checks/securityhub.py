from __future__ import annotations

from botocore.exceptions import ClientError

from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def _list_active_findings(client) -> list[dict]:
    findings: list[dict] = []
    token = None
    while True:
        request = {
            "Filters": {
                "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
            },
            "MaxResults": 100,
        }
        if token:
            request["NextToken"] = token
        response = client.get_findings(**request)
        findings.extend(response.get("Findings", []))
        token = response.get("NextToken")
        if not token:
            return findings


def scan_securityhub(client, report: ScanReport, region: str) -> None:
    """Check Security Hub status and summarize active high-severity findings."""
    try:
        hub = client.describe_hub()
    except ClientError as exc:
        code = _error_code(exc)
        # InvalidAccessException alone can also mean insufficient permissions.
        message = str(exc.response.get("Error", {}).get("Message", "")).strip()
        unsubscribed = code == "InvalidAccessException" and message in {
            f"Account {report.account_id} is not subscribed to AWS Security Hub{suffix}"
            for suffix in ("", " CSPM")
        }
        if code == "ResourceNotFoundException" or unsubscribed:
            report.findings.append(Finding(
                "SECURITYHUB_NOT_ENABLED", "Security Hub is not enabled in this region", "MEDIUM",
                "account", region,
                "Security Hub did not return a Hub resource for the selected region.",
                "Enable Security Hub only if you need its findings aggregation and control checks; review service pricing first.",
                {"region_checked": region, "reason": "not_subscribed" if unsubscribed else "hub_not_found"},
                ["AWS Foundational Security Best Practices"],
            ))
        else:
            report.add_error("securityhub", "DescribeHub", code)
        return

    hub_arn = hub.get("HubArn", f"arn:aws:securityhub:{region}:{report.account_id}:hub/default")
    report.add_pass("SECURITYHUB_ENABLED", "Security Hub is enabled", hub_arn)

    try:
        findings = _list_active_findings(client)
    except ClientError as exc:
        report.add_error("securityhub", "GetFindings", _error_code(exc))
        return

    high_count = 0
    critical_count = 0
    for finding in findings:
        label = str(finding.get("Severity", {}).get("Label", "")).upper()
        if label == "CRITICAL":
            critical_count += 1
        elif label == "HIGH":
            high_count += 1

    if high_count or critical_count:
        report.findings.append(Finding(
            "SECURITYHUB_ACTIVE_HIGH_FINDINGS",
            "Security Hub has active high-severity findings",
            "CRITICAL" if critical_count else "HIGH",
            hub_arn, region,
            "Security Hub returned active findings labeled HIGH or CRITICAL.",
            "Review the source findings and their remediation guidance in Security Hub; verify resource context before changing anything.",
            {
                "active_finding_count": len(findings),
                "high_count": high_count,
                "critical_count": critical_count,
            },
            ["AWS Foundational Security Best Practices"],
        ))
    else:
        report.add_pass(
            "SECURITYHUB_ACTIVE_HIGH_FINDINGS",
            "Security Hub has no active high-severity findings",
            hub_arn,
        )
