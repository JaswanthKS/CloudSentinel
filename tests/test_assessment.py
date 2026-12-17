import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from typer.testing import CliRunner

from cloudsentinel.cli import app
from cloudsentinel.models import Finding, ScanReport
from cloudsentinel.reporting import compare_reports


class AssessmentTests(unittest.TestCase):
    def test_partial_scan_does_not_claim_resolution(self):
        report = ScanReport.start("123456789012")
        previous = report.to_dict()
        previous["findings"] = [{"check_id": "A", "resource": "example"}]
        report.add_error("securityhub", "DescribeHub", "InvalidAccessException")
        result = compare_reports(report.to_dict(), previous)
        self.assertEqual(result["resolved_count"], 0)
        self.assertEqual(result["unverified_count"], 1)
        self.assertEqual(result["unverified_findings"][0]["check_id"], "A")

    @patch("cloudsentinel.cli.run_scan")
    def test_pdf_and_json_with_errors_and_long_resources(self, scan):
        report = ScanReport.start("123456789012")
        report.add_error("securityhub", "DescribeHub", "InvalidAccessException")
        for i in range(25):
            report.findings.append(Finding("TEST", "A & B <example>", "HIGH",
                                           "x" * 300 + str(i), None, "Details", "Review"))
        scan.return_value = report
        with tempfile.TemporaryDirectory() as folder:
            pdf = Path(folder) / "nested" / "result.pdf"
            output = Path(folder) / "result.json"
            result = CliRunner().invoke(app, ["--output", str(output), "--pdf", str(pdf)])
            self.assertEqual(result.exit_code, 0, result.output)
            self.assertTrue(pdf.read_bytes().startswith(b"%PDF-"))
            self.assertIsNone(json.loads(output.read_text())["score"])
            scan.assert_called_once()

    @patch("cloudsentinel.cli.run_scan")
    def test_rejects_same_path_before_scanning(self, scan):
        result = CliRunner().invoke(app, ["--output", "result", "--pdf", "./result"])
        self.assertEqual(result.exit_code, 2)
        scan.assert_not_called()
