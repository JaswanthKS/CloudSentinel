import unittest
from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.checks.ec2 import (
    scan_instances,
    scan_security_groups,
    scan_volumes,
    scan_vpc_controls,
)
from cloudsentinel.models import ScanReport


def mock_ec2(**inventories):
    """Build a small paginator-backed EC2 client for scanner tests."""
    client = Mock()
    paginators = {}
    for operation, (result_key, items) in inventories.items():
        paginator = Mock()
        paginator.paginate.return_value = [{result_key: items}]
        paginators[operation] = paginator
    client.get_paginator.side_effect = paginators.__getitem__
    return client, paginators


class EC2CheckTests(unittest.TestCase):
    def test_security_groups_flag_public_ipv4_and_ipv6_ingress_by_risk(self):
        client, _ = mock_ec2(
            describe_security_groups=("SecurityGroups", [
                {
                    "GroupId": "sg-all",
                    "IpPermissions": [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                },
                {
                    "GroupId": "sg-ssh",
                    "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                        "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}],
                },
                {
                    "GroupId": "sg-web",
                    "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}],
                },
                {
                    "GroupId": "sg-private",
                    "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                        "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}],
                },
            ]),
        )
        report = ScanReport.start("123456789012")

        scan_security_groups(client, report, "us-east-1")

        findings = {finding.resource: finding for finding in report.findings}
        self.assertEqual(findings["sg-all"].severity, "CRITICAL")
        self.assertEqual(findings["sg-ssh"].severity, "HIGH")
        self.assertEqual(findings["sg-web"].severity, "LOW")
        self.assertNotIn("sg-private", findings)
        self.assertTrue(any(item["cidrs"] == ["::/0"] for item in findings["sg-ssh"].evidence["open_rules"]))
        self.assertEqual(len(report.passed_checks), 1)

    def test_flags_public_instance_addresses_and_unencrypted_volumes(self):
        instance_client, _ = mock_ec2(
            describe_instances=("Reservations", [{"Instances": [
                {"InstanceId": "i-public", "PublicIpAddress": "203.0.113.10", "State": {"Name": "running"},
                 "VpcId": "vpc-1", "SecurityGroups": [{"GroupId": "sg-1"}]},
                {"InstanceId": "i-private", "State": {"Name": "running"}},
            ]}]),
        )
        volume_client, _ = mock_ec2(
            describe_volumes=("Volumes", [
                {"VolumeId": "vol-clear", "Encrypted": False, "VolumeType": "gp3", "Size": 40,
                 "Attachments": [{"InstanceId": "i-public"}]},
                {"VolumeId": "vol-encrypted", "Encrypted": True},
            ]),
        )
        report = ScanReport.start("123456789012")

        scan_instances(instance_client, report, "us-east-1")
        scan_volumes(volume_client, report, "us-east-1")

        findings = {finding.resource: finding for finding in report.findings}
        self.assertEqual(findings["i-public"].check_id, "EC2_INSTANCE_PUBLIC_IP")
        self.assertEqual(findings["i-public"].severity, "LOW")
        self.assertEqual(findings["vol-clear"].check_id, "EC2_EBS_ENCRYPTION")
        self.assertEqual(findings["vol-clear"].severity, "MEDIUM")
        self.assertEqual(len(report.passed_checks), 1)

    def test_flags_default_vpc_and_missing_flow_logs(self):
        client, _ = mock_ec2(
            describe_vpcs=("Vpcs", [
                {"VpcId": "vpc-default", "IsDefault": True, "State": "available", "CidrBlock": "172.31.0.0/16"},
                {"VpcId": "vpc-logged", "IsDefault": False, "State": "available", "CidrBlock": "10.0.0.0/16"},
            ]),
            describe_flow_logs=("FlowLogs", [
                {"ResourceType": "VPC", "ResourceId": "vpc-logged", "FlowLogStatus": "ACTIVE"},
            ]),
        )
        report = ScanReport.start("123456789012")

        scan_vpc_controls(client, report, "us-east-1")

        findings = {(finding.check_id, finding.resource) for finding in report.findings}
        self.assertIn(("EC2_DEFAULT_VPC", "vpc-default"), findings)
        self.assertIn(("EC2_VPC_FLOW_LOGS", "vpc-default"), findings)
        self.assertEqual(
            {(item["check_id"], item["resource"]) for item in report.passed_checks},
            {("EC2_DEFAULT_VPC", "vpc-logged"), ("EC2_VPC_FLOW_LOGS", "vpc-logged")},
        )

    def test_records_permission_errors_without_fabricating_findings(self):
        client, paginators = mock_ec2(describe_security_groups=("SecurityGroups", []))
        paginators["describe_security_groups"].paginate.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied"}}, "DescribeSecurityGroups"
        )
        report = ScanReport.start("123456789012")

        scan_security_groups(client, report, "us-east-1")

        self.assertEqual(report.findings, [])
        self.assertEqual(report.passed_checks, [])
        self.assertEqual(report.errors, [{
            "service": "ec2", "operation": "DescribeSecurityGroups", "message": "AccessDenied"
        }])


if __name__ == "__main__":
    unittest.main()
