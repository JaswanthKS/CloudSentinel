import json
import tempfile
import unittest
from datetime import date
from pathlib import Path

from cloudsentinel.reporting import apply_exceptions, compare_reports, load_baseline, load_exceptions


class ReportingTests(unittest.TestCase):
    def test_compare_reports_tracks_new_resolved_retained_and_severity_changes(self):
        baseline = {
            "account_id": "123456789012",
            "started_at": "2026-01-01T00:00:00+00:00",
            "findings": [
                {"check_id": "A", "resource": "one", "region": "us-east-1", "severity": "LOW", "title": "Old"},
                {"check_id": "B", "resource": "two", "region": "us-east-1", "severity": "HIGH", "title": "Resolved"},
            ],
        }
        current = {
            "account_id": "123456789012",
            "findings": [
                {"check_id": "A", "resource": "one", "region": "us-east-1", "severity": "MEDIUM", "title": "Changed"},
                {"check_id": "C", "resource": "three", "region": "us-west-2", "severity": "HIGH", "title": "New"},
            ],
        }

        result = compare_reports(current, baseline)

        self.assertEqual(result["new_count"], 1)
        self.assertEqual(result["resolved_count"], 1)
        self.assertEqual(result["retained_count"], 1)
        self.assertEqual(result["severity_changes"][0]["previous_severity"], "LOW")
        self.assertEqual(result["severity_changes"][0]["current_severity"], "MEDIUM")

    def test_compare_reports_sorts_null_and_named_regions(self):
        baseline = {
            "account_id": "123456789012",
            "findings": [
                {"check_id": "A", "resource": "same", "region": None, "severity": "LOW"},
                {"check_id": "A", "resource": "same", "region": "us-east-1", "severity": "LOW"},
            ],
        }
        current = {"account_id": "123456789012", "findings": []}

        result = compare_reports(current, baseline)

        self.assertEqual(result["resolved_count"], 2)

    def test_compare_reports_rejects_different_accounts(self):
        with self.assertRaisesRegex(ValueError, "does not match"):
            compare_reports({"account_id": "a", "findings": []}, {"account_id": "b", "findings": []})

    def test_load_baseline_requires_report_shape(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "baseline.json"
            path.write_text(json.dumps({"account_id": "123", "findings": []}), encoding="utf-8")
            self.assertEqual(load_baseline(path)["account_id"], "123")
            path.write_text("[]", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "JSON object"):
                load_baseline(path)

    def test_load_exceptions_requires_exact_targets_and_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.json"
            path.write_text(json.dumps({"exceptions": [{
                "check_id": "S3_VERSIONING",
                "resource": "example-bucket",
                "region": "us-east-1",
                "reason": "Legacy archive bucket under approved exception.",
                "expires_on": "2027-03-31",
            }]}), encoding="utf-8")
            entries = load_exceptions(path)
            self.assertEqual(entries[0]["check_id"], "S3_VERSIONING")
            path.write_text(json.dumps({"exceptions": [{
                "check_id": "S3_VERSIONING", "resource": "bucket*", "reason": "Too broad", "expires_on": "2027-03-31",
            }]}), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "wildcards"):
                load_exceptions(path)

    def test_load_exceptions_rejects_compact_non_yyyy_mm_dd_expiry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "exceptions.json"
            path.write_text(json.dumps({"exceptions": [{
                "check_id": "S3_VERSIONING",
                "resource": "example-bucket",
                "reason": "Reviewed exception.",
                "expires_on": "20270101",
            }]}), encoding="utf-8")

            with self.assertRaisesRegex(ValueError, "YYYY-MM-DD"):
                load_exceptions(path)

    def test_apply_exceptions_marks_matches_and_reports_expired_or_stale_entries(self):
        report = {
            "findings": [{
                "check_id": "S3_VERSIONING",
                "resource": "example-bucket",
                "region": "us-east-1",
                "severity": "LOW",
            }],
        }
        entries = [
            {"check_id": "S3_VERSIONING", "resource": "example-bucket", "region": "us-east-1",
             "reason": "Approved maintenance window.", "expires_on": "2026-12-31"},
            {"check_id": "EC2_DEFAULT_VPC", "resource": "vpc-old", "region": "us-east-1",
             "reason": "Expired review.", "expires_on": "2026-01-01"},
            {"check_id": "CLOUDTRAIL_LOGGING", "resource": "trail-old", "region": "us-east-1",
             "reason": "Resource has been removed.", "expires_on": "2027-01-01"},
        ]

        counts = apply_exceptions(report, entries, today=date(2026, 12, 12))

        self.assertEqual(counts, {"matched": 1, "expired": 1, "stale": 1})
        self.assertEqual(report["findings"][0]["exception"]["reason"], "Approved maintenance window.")
        self.assertEqual([item["status"] for item in report["exceptions"]], ["active", "expired", "stale"])


if __name__ == "__main__":
    unittest.main()
