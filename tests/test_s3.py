import unittest
from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.checks.s3 import scan_s3
from cloudsentinel.models import ScanReport


def client_error(code, operation):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, operation)


def configured_client():
    client = Mock()
    client.list_buckets.return_value = {"Buckets": [{"Name": "demo"}]}
    client.get_bucket_location.return_value = {"LocationConstraint": None}
    client.get_public_access_block.return_value = {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    }
    client.get_bucket_policy_status.return_value = {"PolicyStatus": {"IsPublic": False}}
    client.get_bucket_encryption.return_value = {"ServerSideEncryptionConfiguration": {"Rules": []}}
    client.get_bucket_versioning.return_value = {"Status": "Enabled"}
    return client


class S3CheckTests(unittest.TestCase):
    def test_passes_bucket_with_all_controls(self):
        report = ScanReport.start("123456789012")

        scan_s3(configured_client(), report)

        self.assertEqual(report.findings, [])
        self.assertEqual(
            {item["check_id"] for item in report.passed_checks},
            {"S3_PUBLIC_ACCESS_BLOCK", "S3_POLICY_PUBLIC", "S3_ENCRYPTION", "S3_VERSIONING"},
        )
        self.assertEqual(report.errors, [])

    def test_classifies_missing_optional_controls_as_findings(self):
        client = configured_client()
        client.get_public_access_block.side_effect = client_error(
            "NoSuchPublicAccessBlockConfiguration", "GetPublicAccessBlock"
        )
        client.get_bucket_policy_status.side_effect = client_error("NoSuchBucketPolicy", "GetBucketPolicyStatus")
        client.get_bucket_encryption.side_effect = client_error(
            "ServerSideEncryptionConfigurationNotFoundError", "GetBucketEncryption"
        )
        client.get_bucket_versioning.return_value = {}
        report = ScanReport.start("123456789012")

        scan_s3(client, report)

        self.assertEqual(
            {finding.check_id for finding in report.findings},
            {"S3_PUBLIC_ACCESS_BLOCK", "S3_ENCRYPTION", "S3_VERSIONING"},
        )
        self.assertEqual(report.findings[0].region, "us-east-1")
        self.assertTrue(any(item["title"] == "No bucket policy is attached" for item in report.passed_checks))

    def test_records_access_denied_at_bucket_list_without_fabricating_findings(self):
        client = configured_client()
        client.list_buckets.side_effect = client_error("AccessDenied", "ListBuckets")
        report = ScanReport.start("123456789012")

        scan_s3(client, report)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.errors, [{
            "service": "s3", "operation": "ListBuckets", "message": "AccessDenied"
        }])
        client.get_bucket_location.assert_not_called()

    def test_records_bucket_permission_failures_and_continues_scanning(self):
        client = configured_client()
        client.get_bucket_location.side_effect = client_error("AccessDenied", "GetBucketLocation")
        client.get_public_access_block.side_effect = client_error("AccessDenied", "GetPublicAccessBlock")
        client.get_bucket_policy_status.side_effect = client_error("AccessDenied", "GetBucketPolicyStatus")
        client.get_bucket_encryption.side_effect = client_error("AccessDenied", "GetBucketEncryption")
        client.get_bucket_versioning.side_effect = client_error("AccessDenied", "GetBucketVersioning")
        report = ScanReport.start("123456789012")

        scan_s3(client, report)

        self.assertEqual(report.findings, [])
        self.assertEqual(len(report.errors), 5)
        self.assertEqual({item["message"] for item in report.errors}, {"AccessDenied"})
        client.get_bucket_versioning.assert_called_once_with(Bucket="demo")


if __name__ == "__main__":
    unittest.main()
