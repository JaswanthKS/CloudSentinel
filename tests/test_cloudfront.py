import unittest
from unittest.mock import Mock

from cloudsentinel.checks.cloudfront import scan_cloudfront
from cloudsentinel.models import ScanReport


class CloudFrontCheckTests(unittest.TestCase):
    def test_flags_http_viewers_origins_weak_tls_and_disabled_logging(self):
        distribution = {
            "Id": "E123",
            "ARN": "arn:aws:cloudfront::123456789012:distribution/E123",
            "DomainName": "d123.example.net",
            "DefaultCacheBehavior": {"ViewerProtocolPolicy": "allow-all"},
            "CacheBehaviors": {"Items": []},
            "Origins": {"Items": [{"Id": "origin-1", "CustomOriginConfig": {"OriginProtocolPolicy": "http-only"}}]},
            "Aliases": {"Items": ["www.example.com"]},
            "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1"},
        }
        paginator = Mock()
        paginator.paginate.return_value = [{"DistributionList": {"Items": [distribution]}}]
        client = Mock()
        client.get_paginator.return_value = paginator
        client.get_distribution_config.return_value = {"DistributionConfig": {"Logging": {"Enabled": False}}}
        report = ScanReport.start("123456789012")

        scan_cloudfront(client, report)
        client.get_distribution_config.assert_called_once_with(Id="E123")

        ids = {finding.check_id for finding in report.findings}
        self.assertEqual(ids, {
            "CLOUDFRONT_VIEWER_HTTPS", "CLOUDFRONT_ORIGIN_HTTPS",
            "CLOUDFRONT_LOGGING", "CLOUDFRONT_MINIMUM_TLS",
        })

    def test_logging_requires_explicit_status(self):
        from botocore.exceptions import ClientError

        for status in ("enabled", "missing", "denied"):
            with self.subTest(status=status):
                client = Mock()
                client.get_paginator.return_value.paginate.return_value = [
                    {"DistributionList": {"Items": [{"Id": "E123"}]}}]
                config = {"Logging": {"Enabled": True}} if status == "enabled" else {}
                client.get_distribution_config.return_value = {"DistributionConfig": config}
                if status == "denied":
                    client.get_distribution_config.side_effect = ClientError(
                        {"Error": {"Code": "AccessDenied"}}, "GetDistributionConfig")
                report = ScanReport.start("123456789012")
                scan_cloudfront(client, report)
                self.assertNotIn("CLOUDFRONT_LOGGING", [f.check_id for f in report.findings])
                passes = [p["check_id"] for p in report.passed_checks]
                self.assertEqual("CLOUDFRONT_LOGGING" in passes, status == "enabled")
                self.assertEqual(bool(report.errors), status != "enabled")
                if status != "enabled":
                    self.assertIsNone(report.score)

    def test_empty_account_inventory_is_reported_as_a_pass(self):
        paginator = Mock()
        paginator.paginate.return_value = [{"DistributionList": {"Items": []}}]
        client = Mock()
        client.get_paginator.return_value = paginator
        report = ScanReport.start("123456789012")

        scan_cloudfront(client, report)

        self.assertEqual(report.passed_checks[0]["check_id"], "CLOUDFRONT_INVENTORY")
        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
