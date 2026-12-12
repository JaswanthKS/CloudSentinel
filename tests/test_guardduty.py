import unittest
from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.checks.guardduty import scan_guardduty
from cloudsentinel.models import ScanReport


def client_error(code, operation):
    return ClientError({"Error": {"Code": code, "Message": "test"}}, operation)


class GuardDutyCheckTests(unittest.TestCase):
    def test_flags_when_no_detector_is_found(self):
        client = Mock()
        client.list_detectors.return_value = {"DetectorIds": []}
        report = ScanReport.start("123456789012")

        scan_guardduty(client, report, "us-east-1")

        self.assertEqual(report.findings[0].check_id, "GUARDDUTY_NOT_ENABLED")
        client.get_detector.assert_not_called()

    def test_flags_detector_that_is_not_enabled(self):
        client = Mock()
        client.list_detectors.return_value = {"DetectorIds": ["detector-1"]}
        client.get_detector.return_value = {"Status": "DISABLED"}
        report = ScanReport.start("123456789012")

        scan_guardduty(client, report, "us-east-1")

        self.assertEqual(report.findings[0].check_id, "GUARDDUTY_DETECTOR_ENABLED")
        client.list_findings.assert_not_called()

    def test_passes_enabled_detector_without_high_findings(self):
        client = Mock()
        client.list_detectors.return_value = {"DetectorIds": ["detector-1"]}
        client.get_detector.return_value = {"Status": "ENABLED"}
        client.list_findings.return_value = {"FindingIds": []}
        report = ScanReport.start("123456789012")

        scan_guardduty(client, report, "us-east-1")

        self.assertEqual(len(report.findings), 0)
        self.assertEqual(
            {item["check_id"] for item in report.passed_checks},
            {"GUARDDUTY_DETECTOR_ENABLED", "GUARDDUTY_ACTIVE_HIGH_FINDINGS"},
        )
        client.get_findings.assert_not_called()

    def test_summarizes_active_high_and_critical_findings(self):
        client = Mock()
        client.list_detectors.return_value = {"DetectorIds": ["detector-1"]}
        client.get_detector.return_value = {"Status": "ENABLED"}
        client.list_findings.return_value = {"FindingIds": ["finding-1", "finding-2"]}
        client.get_findings.return_value = {
            "Findings": [{"Severity": 8.0}, {"Severity": 9.2}],
        }
        report = ScanReport.start("123456789012")

        scan_guardduty(client, report, "us-east-1")

        finding = next(item for item in report.findings if item.check_id == "GUARDDUTY_ACTIVE_HIGH_FINDINGS")
        self.assertEqual(finding.severity, "CRITICAL")
        self.assertEqual(finding.evidence["high_count"], 1)
        self.assertEqual(finding.evidence["critical_count"], 1)

    def test_paginates_detector_and_active_finding_inventory(self):
        client = Mock()
        client.list_detectors.side_effect = [
            {"DetectorIds": ["detector-1"], "NextToken": "detector-page-2"},
            {"DetectorIds": ["detector-2"]},
        ]
        client.get_detector.return_value = {"Status": "ENABLED"}
        client.list_findings.side_effect = [
            {"FindingIds": ["finding-1"], "NextToken": "finding-page-2"},
            {"FindingIds": ["finding-2"]},
            {"FindingIds": []},
        ]
        client.get_findings.return_value = {"Findings": [{"Severity": 7.5}, {"Severity": 2.0}]}
        report = ScanReport.start("123456789012")

        scan_guardduty(client, report, "us-east-1")

        self.assertEqual(client.list_detectors.call_count, 2)
        self.assertEqual(client.list_detectors.call_args_list[1].kwargs["NextToken"], "detector-page-2")
        self.assertEqual(client.list_findings.call_count, 3)
        self.assertEqual(client.list_findings.call_args_list[1].kwargs["NextToken"], "finding-page-2")
        summary = next(f for f in report.findings if f.check_id == "GUARDDUTY_ACTIVE_HIGH_FINDINGS")
        self.assertEqual(summary.evidence["high_count"], 1)
        self.assertEqual(summary.evidence["active_finding_count"], 2)


    def test_records_permission_failure_without_inventing_findings(self):
        client = Mock()
        client.list_detectors.side_effect = client_error("AccessDeniedException", "ListDetectors")
        report = ScanReport.start("123456789012")

        scan_guardduty(client, report, "us-east-1",)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.errors[0]["service"], "guardduty")
        self.assertEqual(report.errors[0]["message"], "AccessDeniedException")


if __name__ == "__main__":
    unittest.main()
