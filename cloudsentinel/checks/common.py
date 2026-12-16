"""Helpers for read-only checks. Keep raw AWS messages and responses out of reports."""
from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.models import Finding, ScanReport

AWS_ERRORS = (BotoCoreError, ClientError)


def error_code(exc):
    if isinstance(exc, ClientError):
        return exc.response.get("Error", {}).get("Code", "Unknown")
    return type(exc).__name__


def inventory(client, report, service, operation, field):
    """Collect every page before evaluating the inventory."""
    try:
        pages = client.get_paginator(operation).paginate()
        return [item for page in pages for item in page.get(field, [])]
    except AWS_ERRORS as exc:
        action = client.meta.method_to_api_mapping[operation]
        report.add_error(service, action, error_code(exc))
        return []


def check(report: ScanReport, check_id: str, resource: str, region: str | None,
          passed: bool, title: str, severity: str, guidance: str, **evidence) -> None:
    if passed:
        report.add_pass(check_id, title, resource)
    else:
        report.findings.append(Finding(
            check_id, f"{title} check failed", severity, resource, region,
            "Observed " + ", ".join(f"{key}={value}" for key, value in evidence.items()) + ".",
            guidance, evidence,
        ))
