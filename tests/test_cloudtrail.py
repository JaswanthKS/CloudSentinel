import unittest
from unittest.mock import Mock

from cloudsentinel.checks.cloudtrail import scan_cloudtrail
from cloudsentinel.models import ScanReport


class CloudTrailCheckTests(unittest.TestCase):
    def test_flags_inactive_single_region_trail_without_validation(self):
        trail = {"Name": "management", "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/management", "IsMultiRegionTrail": False, "LogFileValidationEnabled": False}
        client = Mock()
        client.describe_trails.return_value = {"trailList": [trail]}
        client.get_trail_status.return_value = {"IsLogging": False, "LatestDeliveryError": "test"}
        report = ScanReport.start("123456789012")

        scan_cloudtrail(client, report, "us-east-1")

        ids = {finding.check_id for finding in report.findings}
        self.assertEqual(ids, {"CLOUDTRAIL_MULTI_REGION", "CLOUDTRAIL_LOG_VALIDATION", "CLOUDTRAIL_LOGGING"})
        client.describe_trails.assert_called_once_with(includeShadowTrails=True)

    def test_flags_when_no_trails_are_found(self):
        client = Mock()
        client.describe_trails.return_value = {"trailList": []}
        report = ScanReport.start("123456789012")

        scan_cloudtrail(client, report, "us-east-1")

        self.assertEqual(report.findings[0].check_id, "CLOUDTRAIL_NO_TRAIL")
        client.get_trail_status.assert_not_called()


if __name__ == "__main__":
    unittest.main()
