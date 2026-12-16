from __future__ import annotations

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.checks.common import check
from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: ClientError | BotoCoreError) -> str:
    if isinstance(exc, ClientError):
        return str(exc.response.get("Error", {}).get("Code", "Unknown"))
    return exc.__class__.__name__


def _items(client, operation: str, result_key: str) -> list[dict]:
    paginator = client.get_paginator(operation)
    return [item for page in paginator.paginate() for item in page.get(result_key, [])]


def _public_ranges(permission: dict) -> list[str]:
    ranges = [
        item["CidrIp"] for item in permission.get("IpRanges", [])
        if item.get("CidrIp") == "0.0.0.0/0"
    ]
    ranges.extend(
        item["CidrIpv6"] for item in permission.get("Ipv6Ranges", [])
        if item.get("CidrIpv6") == "::/0"
    )
    return ranges


def _port_range(permission: dict) -> str:
    protocol = str(permission.get("IpProtocol", "unknown"))
    if protocol == "-1":
        return "all"
    start = permission.get("FromPort")
    end = permission.get("ToPort")
    if start is None and end is None:
        return "all"
    return str(start) if start == end else f"{start}-{end}"


def scan_security_groups(ec2, report: ScanReport, region: str) -> None:
    """Find security-group ingress rules open to every IPv4 or IPv6 address."""
    try:
        groups = _items(ec2, "describe_security_groups", "SecurityGroups")
    except (ClientError, BotoCoreError) as exc:
        report.add_error("ec2", "DescribeSecurityGroups", _error_code(exc))
        return

    admin_ports = {22, 3389}
    database_ports = {1433, 1521, 3306, 5432, 6379, 27017}
    for group in groups:
        exposed = []
        severity = "LOW"
        for permission in group.get("IpPermissions", []):
            cidrs = _public_ranges(permission)
            if not cidrs:
                continue
            ports = _port_range(permission)
            item = {"protocol": permission.get("IpProtocol"), "ports": ports, "cidrs": cidrs}
            exposed.append(item)
            if ports == "all":
                severity = "CRITICAL"
            elif severity != "CRITICAL":
                try:
                    first, last = (int(value) for value in ports.split("-", 1)) if "-" in ports else (int(ports), int(ports))
                    covered = set(range(first, min(last, 65535) + 1))
                except ValueError:
                    covered = set()
                if covered == set(range(0, 65536)):
                    severity = "CRITICAL"
                elif covered & admin_ports:
                    severity = "HIGH"
                elif covered & database_ports and severity not in {"HIGH", "CRITICAL"}:
                    severity = "HIGH"
                elif covered - {80, 443, 8080, 8443} and severity not in {"HIGH", "CRITICAL"}:
                    severity = "MEDIUM"

        group_id = group.get("GroupId", "unknown")
        name = group.get("GroupName", "")
        resource = f"{group_id} ({name})" if name else group_id
        if exposed:
            report.findings.append(Finding(
                "EC2_SG_PUBLIC_INGRESS", "Security group allows ingress from the internet", severity,
                resource, region,
                "One or more inbound rules accept traffic from 0.0.0.0/0 or ::/0. Exposure severity is based on the configured port range; verify the attached resources and intended access.",
                "Restrict source CIDRs to required networks, use a managed access path, and remove rules that are no longer needed.",
                {"vpc_id": group.get("VpcId"), "open_rules": exposed},
                ["AWS Foundational Security Best Practices", "CIS AWS Foundations"],
            ))
        else:
            report.add_pass("EC2_SG_PUBLIC_INGRESS", "Security group has no unrestricted internet ingress", resource)


def scan_instances(ec2, report: ScanReport, region: str) -> None:
    """Flag running instances assigned a public IPv4 address for review."""
    try:
        reservations = _items(ec2, "describe_instances", "Reservations")
    except (ClientError, BotoCoreError) as exc:
        report.add_error("ec2", "DescribeInstances", _error_code(exc))
        return

    for reservation in reservations:
        for instance in reservation.get("Instances", []):
            metadata = instance.get("MetadataOptions", {})
            if (metadata.get("HttpEndpoint") == "enabled" and "HttpTokens" in metadata
                    and instance.get("State", {}).get("Name") not in {"terminated", "shutting-down"}):
                check(report, "EC2_IMDSV2", instance["InstanceId"], region,
                      metadata["HttpTokens"] == "required", "EC2 instance metadata token enforcement",
                      "MEDIUM", "Verify workload compatibility and require IMDSv2 tokens.",
                      http_tokens=metadata["HttpTokens"])
            public_ip = instance.get("PublicIpAddress")
            if not public_ip:
                continue
            instance_id = instance.get("InstanceId", "unknown")
            report.findings.append(Finding(
                "EC2_INSTANCE_PUBLIC_IP", "EC2 instance has a public IPv4 address", "LOW",
                instance_id, region,
                "The instance has a public IPv4 address. This is an exposure indicator, not proof that a service is reachable; security-group and network controls still apply.",
                "Confirm that direct internet addressing is required. Prefer private addressing and a controlled ingress service when practical.",
                {"public_ip": public_ip, "state": instance.get("State", {}).get("Name"), "vpc_id": instance.get("VpcId"),
                 "security_groups": [g.get("GroupId") for g in instance.get("SecurityGroups", [])]},
                ["AWS Foundational Security Best Practices"],
            ))


def scan_volumes(ec2, report: ScanReport, region: str) -> None:
    """Check EBS volumes for at-rest encryption."""
    try:
        volumes = _items(ec2, "describe_volumes", "Volumes")
    except (ClientError, BotoCoreError) as exc:
        report.add_error("ec2", "DescribeVolumes", _error_code(exc))
        return

    for volume in volumes:
        volume_id = volume.get("VolumeId", "unknown")
        if volume.get("Encrypted"):
            report.add_pass("EC2_EBS_ENCRYPTION", "EBS volume is encrypted", volume_id)
            continue
        report.findings.append(Finding(
            "EC2_EBS_ENCRYPTION", "EBS volume is not encrypted", "MEDIUM", volume_id, region,
            "The volume reports Encrypted=false.",
            "Plan a migration to an encrypted volume using a snapshot and restore workflow; review application downtime and key-management requirements.",
            {"state": volume.get("State"), "volume_type": volume.get("VolumeType"), "size_gib": volume.get("Size"),
             "attached_instance_ids": [item.get("InstanceId") for item in volume.get("Attachments", [])]},
            ["AWS Foundational Security Best Practices", "CIS AWS Foundations"],
        ))


def scan_vpc_controls(ec2, report: ScanReport, region: str) -> None:
    """Check for default VPCs and VPCs without flow-log coverage."""
    try:
        vpcs = _items(ec2, "describe_vpcs", "Vpcs")
    except (ClientError, BotoCoreError) as exc:
        report.add_error("ec2", "DescribeVpcs", _error_code(exc))
        return

    try:
        flow_logs = _items(ec2, "describe_flow_logs", "FlowLogs")
    except (ClientError, BotoCoreError) as exc:
        report.add_error("ec2", "DescribeFlowLogs", _error_code(exc))
        flow_logs = None

    logged_vpcs = {
        log.get("ResourceId") for log in flow_logs
        if log.get("ResourceType") == "VPC" and log.get("FlowLogStatus") == "ACTIVE"
    } if flow_logs is not None else set()

    for vpc in vpcs:
        vpc_id = vpc.get("VpcId", "unknown")
        if vpc.get("IsDefault"):
            report.findings.append(Finding(
                "EC2_DEFAULT_VPC", "Default VPC is present", "LOW", vpc_id, region,
                "A default VPC remains available in this region. Its presence alone does not mean it is exposed or in use.",
                "Review whether workloads use the default VPC. Remove or constrain it only after confirming dependencies.",
                {"state": vpc.get("State"), "cidr_block": vpc.get("CidrBlock")},
                ["CIS AWS Foundations"],
            ))
        else:
            report.add_pass("EC2_DEFAULT_VPC", "VPC is not the default VPC", vpc_id)

        if flow_logs is None:
            continue
        if vpc_id in logged_vpcs:
            report.add_pass("EC2_VPC_FLOW_LOGS", "VPC has an active flow log", vpc_id)
        else:
            report.findings.append(Finding(
                "EC2_VPC_FLOW_LOGS", "VPC has no active flow log", "MEDIUM", vpc_id, region,
                "No active VPC-level flow log was returned. Subnet or network-interface logs are not counted by this check.",
                "Enable VPC Flow Logs and send records to an approved CloudWatch Logs group or S3 destination with an appropriate retention policy.",
                {"vpc_id": vpc_id},
                ["AWS Foundational Security Best Practices", "CIS AWS Foundations"],
            ))


def scan_ebs_default(ec2, report: ScanReport, region: str) -> None:
    try:
        enabled = ec2.get_ebs_encryption_by_default()["EbsEncryptionByDefault"]
    except (BotoCoreError, ClientError) as exc:
        report.add_error("ec2", "GetEbsEncryptionByDefault", _error_code(exc))
        return
    check(report, "EC2_EBS_DEFAULT_ENCRYPTION", region, region, enabled,
          "Regional EBS encryption by default", "MEDIUM",
          "Enable EBS encryption by default for new volumes in this region.",
          encryption_by_default=enabled)
