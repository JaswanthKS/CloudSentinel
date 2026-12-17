import unittest
from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.checks.securityhub import scan_securityhub
from cloudsentinel.models import ScanReport


def client_error(code, operation):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, operation)


class SecurityHubCheckTests(unittest.TestCase):
    def test_flags_when_security_hub_is_not_enabled(self):
        client = Mock()
        client.describe_hub.side_effect = client_error("ResourceNotFoundException", "DescribeHub")
        report = ScanReport.start("123456789012")

        scan_securityhub(client, report, "us-east-1")

        self.assertEqual(report.findings[0].check_id, "SECURITYHUB_NOT_ENABLED")
        client.get_findings.assert_not_called()

    def test_records_permission_failure_without_inventing_disabled_finding(self):
        client = Mock()
        client.describe_hub.side_effect = client_error("InvalidAccessException", "DescribeHub")
        report = ScanReport.start("123456789012")

        scan_securityhub(client, report, "us-east-1")

        self.assertEqual(report.findings, [])
        self.assertEqual(report.errors[0]["message"], "InvalidAccessException")

    def test_explicit_non_subscription_for_current_account(self):
        for suffix in ("", " CSPM"):
            with self.subTest(suffix=suffix):
                client = Mock()
                message = f"Account 123456789012 is not subscribed to AWS Security Hub{suffix}"
                client.describe_hub.side_effect = ClientError(
                    {"Error": {"Code": "InvalidAccessException", "Message": message}}, "DescribeHub")
                report = ScanReport.start("123456789012")
                scan_securityhub(client, report, "us-east-1")
                self.assertFalse(report.errors)
                self.assertEqual(report.score, 96)
                self.assertEqual(report.findings[0].evidence["reason"], "not_subscribed")
                self.assertNotIn(message, str(report.to_dict()))
                client.get_findings.assert_not_called()

    def test_unrelated_access_errors_remain_incomplete(self):
        for code, message in [
            ("AccessDenied", "Account 123456789012 is not subscribed to AWS Security Hub CSPM"),
            ("InvalidAccessException", "Account 999999999999 is not subscribed to AWS Security Hub"),
            ("InvalidAccessException", "User is not authorized to perform this action"),
        ]:
            with self.subTest(code=code, message=message):
                client = Mock()
                client.describe_hub.side_effect = ClientError(
                    {"Error": {"Code": code, "Message": message}}, "DescribeHub")
                report = ScanReport.start("123456789012")
                scan_securityhub(client, report, "us-east-1")
                self.assertIsNone(report.score)
                self.assertEqual(report.errors[0]["message"], code)
                self.assertFalse(report.findings)
                client.get_findings.assert_not_called()

    def test_passes_when_no_active_high_findings_are_present(self):
        client = Mock()
        client.describe_hub.return_value = {"HubArn": "arn:aws:securityhub:us-east-1:123456789012:hub/default"}
        client.get_findings.return_value = {"Findings": []}
        report = ScanReport.start("123456789012")

        scan_securityhub(client, report, "us-east-1")

        self.assertEqual(report.findings, [])
        self.assertEqual(
            {item["check_id"] for item in report.passed_checks},
            {"SECURITYHUB_ENABLED", "SECURITYHUB_ACTIVE_HIGH_FINDINGS"},
        )

    def test_summarizes_active_high_and_critical_findings(self):
        client = Mock()
        client.describe_hub.return_value = {"HubArn": "arn:aws:securityhub:us-east-1:123456789012:hub/default"}
        client.get_findings.return_value = {
            "Findings": [
                {"Severity": {"Label": "HIGH"}},
                {"Severity": {"Label": "CRITICAL"}},
                {"Severity": {"Label": "LOW"}},
            ],
        }
        report = ScanReport.start("123456789012")

        scan_securityhub(client, report, "us-east-1")

        finding = next(item for item in report.findings if item.check_id == "SECURITYHUB_ACTIVE_HIGH_FINDINGS")
        self.assertEqual(finding.severity, "CRITICAL")
        self.assertEqual(finding.evidence["active_finding_count"], 3)
        self.assertEqual(finding.evidence["high_count"], 1)
        self.assertEqual(finding.evidence["critical_count"], 1)


if __name__ == "__main__":
    unittest.main()
