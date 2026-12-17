from __future__ import annotations

from botocore.exceptions import ClientError

from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def _behaviors(distribution: dict) -> list[tuple[str, dict]]:
    config = distribution.get("DefaultCacheBehavior") or {}
    items = [("default", config)] if config else []
    ordered = distribution.get("CacheBehaviors", {}).get("Items", []) or []
    items.extend((f"ordered-{index + 1}", behavior) for index, behavior in enumerate(ordered))
    return items


def scan_cloudfront(client, report: ScanReport) -> None:
    """Inspect CloudFront distribution protocol and logging settings."""
    try:
        paginator = client.get_paginator("list_distributions")
        distributions = [
            distribution
            for page in paginator.paginate()
            for distribution in page.get("DistributionList", {}).get("Items", []) or []
        ]
    except ClientError as exc:
        report.add_error("cloudfront", "ListDistributions", _error_code(exc))
        return

    if not distributions:
        report.add_pass("CLOUDFRONT_INVENTORY", "No CloudFront distributions found", "account")
        return

    for distribution in distributions:
        distribution_id = distribution.get("Id", "unknown")
        domain = distribution.get("DomainName", distribution_id)
        resource = distribution.get("ARN", distribution_id)
        region = "global"

        behaviors = _behaviors(distribution)
        insecure = [name for name, behavior in behaviors if behavior.get("ViewerProtocolPolicy") == "allow-all"]
        if insecure:
            report.findings.append(Finding(
                "CLOUDFRONT_VIEWER_HTTPS", "CloudFront behavior permits HTTP", "MEDIUM", resource, region,
                "One or more cache behaviors allow viewers to use HTTP without redirecting to HTTPS.",
                "Set viewer protocol policy to redirect-to-https or https-only for the affected behaviors.",
                {"distribution": domain, "behaviors": insecure}, ["AWS Foundational Security Best Practices"],
            ))
        elif behaviors:
            report.add_pass("CLOUDFRONT_VIEWER_HTTPS", "CloudFront behaviors require or redirect to HTTPS", resource)

        insecure_origins = []
        for origin in distribution.get("Origins", {}).get("Items", []) or []:
            custom = origin.get("CustomOriginConfig") or {}
            protocol = custom.get("OriginProtocolPolicy")
            if protocol in {"http-only", "match-viewer"}:
                insecure_origins.append({"origin_id": origin.get("Id", "unknown"), "protocol_policy": protocol})
        if insecure_origins:
            report.findings.append(Finding(
                "CLOUDFRONT_ORIGIN_HTTPS", "CloudFront origin may use HTTP", "MEDIUM", resource, region,
                "A custom origin uses HTTP only or follows the viewer protocol, which may allow an HTTP origin connection.",
                "Use HTTPS-only for custom origins when the origin supports HTTPS, then verify the origin certificate.",
                {"distribution": domain, "origins": insecure_origins}, ["AWS Foundational Security Best Practices"],
            ))
        else:
            report.add_pass("CLOUDFRONT_ORIGIN_HTTPS", "No custom origin permits an HTTP-only connection", resource)

        # ListDistributions has no Logging field. Never infer status from its absence.
        try:
            config = client.get_distribution_config(Id=distribution_id)["DistributionConfig"]
        except ClientError as exc:
            report.add_error("cloudfront", "GetDistributionConfig", _error_code(exc))
        else:
            enabled = (config.get("Logging") or {}).get("Enabled")
            if enabled is True:
                report.add_pass("CLOUDFRONT_LOGGING", "CloudFront legacy logging is enabled", resource)
            elif enabled is False:
                report.findings.append(Finding(
                    "CLOUDFRONT_LOGGING", "CloudFront legacy logging is disabled", "LOW", resource, region,
                    "Legacy standard logging is off. This check does not inspect standard logging v2.",
                    "Verify other log delivery methods before deciding whether to enable legacy logging.",
                    {"legacy_logging_enabled": False}, [],
                ))
            else:
                report.add_error("cloudfront", "GetDistributionConfig", "MissingLoggingStatus")

        aliases = distribution.get("Aliases", {}).get("Items", []) or []
        cert = distribution.get("ViewerCertificate") or {}
        minimum_protocol = cert.get("MinimumProtocolVersion")
        weak_protocols = {"SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016", "TLSv1.1_2019"}
        if aliases:
            if minimum_protocol in weak_protocols:
                report.findings.append(Finding(
                    "CLOUDFRONT_MINIMUM_TLS", "CloudFront custom domain allows an older TLS policy", "HIGH", resource, region,
                    "The distribution uses an older minimum TLS security policy for custom-domain viewers.",
                    "Select a current TLS security policy supported by the clients that must access the site.",
                    {"minimum_protocol_version": minimum_protocol, "aliases_count": len(aliases)},
                    ["AWS Foundational Security Best Practices"],
                ))
            elif minimum_protocol:
                report.add_pass("CLOUDFRONT_MINIMUM_TLS", "CloudFront custom domain uses a modern TLS policy", resource)
