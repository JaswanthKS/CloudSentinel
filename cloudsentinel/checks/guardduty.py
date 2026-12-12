from __future__ import annotations

from botocore.exceptions import ClientError

from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def _list_detector_ids(client) -> list[str]:
    detector_ids: list[str] = []
    token = None
    while True:
        request = {"MaxResults": 50}
        if token:
            request["NextToken"] = token
        response = client.list_detectors(**request)
        detector_ids.extend(response.get("DetectorIds", []))
        token = response.get("NextToken")
        if not token:
            return detector_ids


def _list_active_finding_ids(client, detector_id: str) -> list[str]:
    finding_ids: list[str] = []
    token = None
    while True:
        request = {
            "DetectorId": detector_id,
            "FindingCriteria": {"Criterion": {"service.archived": {"Eq": ["false"]}}},
            "MaxResults": 50,
        }
        if token:
            request["NextToken"] = token
        response = client.list_findings(**request)
        finding_ids.extend(response.get("FindingIds", []))
        token = response.get("NextToken")
        if not token:
            return finding_ids


def scan_guardduty(client, report: ScanReport, region: str) -> None:
    """Check GuardDuty detector status and summarize active high-severity findings."""
    try:
        detector_ids = _list_detector_ids(client)
    except ClientError as exc:
        report.add_error("guardduty", "ListDetectors", _error_code(exc))
        return

    if not detector_ids:
        report.findings.append(Finding(
            "GUARDDUTY_NOT_ENABLED", "GuardDuty is not enabled in this region", "HIGH",
            "account", region,
            "No GuardDuty detector was returned for the selected region.",
            "Enable GuardDuty in regions where threat detection is required, after reviewing service pricing and data sources.",
            {"region_checked": region}, ["AWS Foundational Security Best Practices"],
        ))
        return

    for detector_id in detector_ids:
        detector_arn = f"arn:aws:guardduty:{region}:{report.account_id}:detector/{detector_id}"
        try:
            detector = client.get_detector(DetectorId=detector_id)
        except ClientError as exc:
            report.add_error("guardduty", f"GetDetector:{detector_id}", _error_code(exc))
            continue

        if detector.get("Status") == "ENABLED":
            report.add_pass("GUARDDUTY_DETECTOR_ENABLED", "GuardDuty detector is enabled", detector_arn)
        else:
            report.findings.append(Finding(
                "GUARDDUTY_DETECTOR_ENABLED", "GuardDuty detector is not enabled", "HIGH",
                detector_arn, region,
                "The detector exists but its status is not ENABLED.",
                "Review the detector configuration and enable GuardDuty if threat detection is required.",
                {"status": detector.get("Status", "unknown")},
                ["AWS Foundational Security Best Practices"],
            ))
            continue

        try:
            finding_ids = _list_active_finding_ids(client, detector_id)
        except ClientError as exc:
            report.add_error("guardduty", f"ListFindings:{detector_id}", _error_code(exc))
            continue

        severity_counts = {"HIGH": 0, "CRITICAL": 0}
        complete = True
        for offset in range(0, len(finding_ids), 50):
            batch = finding_ids[offset:offset + 50]
            try:
                response = client.get_findings(DetectorId=detector_id, FindingIds=batch)
            except ClientError as exc:
                report.add_error("guardduty", f"GetFindings:{detector_id}", _error_code(exc))
                complete = False
                continue
            for finding in response.get("Findings", []):
                try:
                    severity = float(finding.get("Severity", 0) or 0)
                except (TypeError, ValueError):
                    continue
                if severity >= 9:
                    severity_counts["CRITICAL"] += 1
                elif severity >= 7:
                    severity_counts["HIGH"] += 1

        if not complete:
            continue

        high_count = severity_counts["HIGH"]
        critical_count = severity_counts["CRITICAL"]
        if high_count or critical_count:
            severity = "CRITICAL" if critical_count else "HIGH"
            report.findings.append(Finding(
                "GUARDDUTY_ACTIVE_HIGH_FINDINGS",
                "GuardDuty has active high-severity findings", severity,
                detector_arn, region,
                "GuardDuty returned active findings with severity 7.0 or higher.",
                "Review the findings in GuardDuty and investigate each alert before deciding whether remediation is needed.",
                {
                    "active_finding_count": len(finding_ids),
                    "high_count": high_count,
                    "critical_count": critical_count,
                },
                ["AWS Foundational Security Best Practices"],
            ))
        else:
            report.add_pass(
                "GUARDDUTY_ACTIVE_HIGH_FINDINGS",
                "GuardDuty has no active high-severity findings",
                detector_arn,
            )
