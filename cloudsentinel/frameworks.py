from __future__ import annotations

from typing import Any


AWS_SECURITY_HUB_CONTROL_REFERENCE = (
    "https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html"
)


def _mapping(control_id: str, coverage: str, scope_note: str) -> dict[str, str]:
    return {
        "framework": "AWS Security Hub CSPM",
        "control_id": control_id,
        "coverage": coverage,
        "scope_note": scope_note,
        "source_url": AWS_SECURITY_HUB_CONTROL_REFERENCE,
        "reference_checked_on": "2026-12-12",
    }


_STATIC_MAPPINGS: dict[str, list[dict[str, str]]] = {
    "IAM_ROOT_MFA": [
        _mapping("IAM.9", "direct", "Checks whether root MFA is enabled; it does not distinguish hardware MFA (IAM.6).")
    ],
    "IAM_USER_MFA": [
        _mapping("IAM.19", "direct", "Checks IAM users returned by ListUsers for an MFA device.")
    ],
    "S3_PUBLIC_ACCESS_BLOCK": [
        _mapping("S3.1", "partial", "Checks the four bucket-level Block Public Access flags, not account-level settings.")
    ],
    "S3_VERSIONING": [
        _mapping("S3.14", "direct", "Checks whether bucket versioning is enabled.")
    ],
    "LAMBDA_PUBLIC_INVOKE": [
        _mapping("Lambda.1", "partial", "Checks wildcard-principal invoke statements without conditions; it does not evaluate every Lambda policy form.")
    ],
    "CLOUDFRONT_VIEWER_HTTPS": [
        _mapping("CloudFront.3", "partial", "Checks viewer protocol policy; it does not evaluate every path covered by the control.")
    ],
    "CLOUDFRONT_ORIGIN_HTTPS": [
        _mapping("CloudFront.9", "direct", "Checks whether custom origins use HTTPS.")
    ],
    "CLOUDFRONT_LOGGING": [
        _mapping("CloudFront.5", "partial", "Checks legacy logging only. Standard logging v2 is outside this check.")
    ],
    "CLOUDFRONT_MINIMUM_TLS": [
        _mapping("CloudFront.15", "partial", "Checks the configured minimum TLS version for custom-domain viewers.")
    ],
    "CLOUDTRAIL_NO_TRAIL": [
        _mapping("CloudTrail.1", "partial", "Checks for a trail; it does not inspect management-event selectors or read/write coverage.")
    ],
    "CLOUDTRAIL_MULTI_REGION": [
        _mapping("CloudTrail.1", "partial", "Checks multi-Region configuration; it does not inspect management-event selectors.")
    ],
    "CLOUDTRAIL_LOGGING": [
        _mapping("CloudTrail.1", "partial", "Checks active delivery status; it does not inspect management-event selectors.")
    ],
    "CLOUDTRAIL_LOG_VALIDATION": [
        _mapping("CloudTrail.4", "direct", "Checks the trail log-file validation setting.")
    ],
    "GUARDDUTY_NOT_ENABLED": [
        _mapping("GuardDuty.1", "direct", "Checks whether a detector exists in the selected Region.")
    ],
    "GUARDDUTY_DETECTOR_ENABLED": [
        _mapping("GuardDuty.1", "direct", "Checks whether the detector in the selected Region is enabled.")
    ],
    "EC2_INSTANCE_PUBLIC_IP": [
        _mapping("EC2.9", "direct", "Checks instances returned with a public IPv4 address.")
    ],
    "EC2_VPC_FLOW_LOGS": [
        _mapping("EC2.6", "partial", "Counts active VPC-level flow logs; it does not assess every flow-log destination or configuration.")
    ],
}


def controls_for(check_id: str, evidence: dict[str, Any]) -> list[dict[str, str]]:
    """Return cautious AWS Security Hub control references for a finding."""
    mappings = list(_STATIC_MAPPINGS.get(check_id, []))

    if check_id == "IAM_ACCESS_KEY_AGE" and evidence.get("threshold_days") == 90:
        mappings.append(_mapping(
            "IAM.3",
            "direct",
            "Mapped only at the Security Hub control's 90-day threshold.",
        ))

    if check_id == "EC2_EBS_ENCRYPTION" and evidence.get("attached_instance_ids"):
        mappings.append(_mapping(
            "EC2.3",
            "direct",
            "Checks an unencrypted EBS volume attached to an instance.",
        ))

    if check_id == "EC2_SG_PUBLIC_INGRESS":
        for rule in evidence.get("open_rules", []):
            ports = str(rule.get("ports", ""))
            port_range = None
            if ports == "all":
                port_range = (0, 65535)
            else:
                try:
                    start, separator, end = ports.partition("-")
                    first = int(start)
                    last = int(end) if separator else first
                    port_range = (first, last)
                except (TypeError, ValueError):
                    pass
            if not port_range:
                continue
            first, last = port_range
            for port, control_id in ((22, "EC2.13"), (3389, "EC2.14")):
                if first <= port <= last:
                    coverage = "direct" if first == port and last == port else "partial"
                    scope_note = (
                        f"Unrestricted ingress includes port {port}."
                        if coverage == "direct"
                        else f"Unrestricted ingress includes port {port} within a broader range."
                    )
                    mapping = _mapping(control_id, coverage, scope_note)
                    if mapping not in mappings:
                        mappings.append(mapping)

    return mappings
