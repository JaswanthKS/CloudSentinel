import unittest

from cloudsentinel.frameworks import controls_for
from cloudsentinel.models import Finding, ScanReport


class FrameworkMappingTests(unittest.TestCase):
    def test_returns_direct_control_mapping_for_matching_default_threshold(self):
        mappings = controls_for("IAM_ACCESS_KEY_AGE", {"threshold_days": 90})

        self.assertEqual([item["control_id"] for item in mappings], ["IAM.3"])
        self.assertEqual(mappings[0]["coverage"], "direct")
        self.assertIn("docs.aws.amazon.com", mappings[0]["source_url"])

    def test_does_not_apply_ninety_day_mapping_to_custom_threshold(self):
        self.assertEqual(controls_for("IAM_ACCESS_KEY_AGE", {"threshold_days": 120}), [])

    def test_marks_lambda_public_policy_mapping_as_partial(self):
        mappings = controls_for("LAMBDA_PUBLIC_INVOKE", {})

        self.assertEqual(mappings[0]["control_id"], "Lambda.1")
        self.assertEqual(mappings[0]["coverage"], "partial")

    def test_maps_only_the_ssh_and_rdp_ports_in_open_ingress(self):
        mappings = controls_for("EC2_SG_PUBLIC_INGRESS", {
            "open_rules": [
                {"ports": "22", "cidrs": ["0.0.0.0/0"]},
                {"ports": "3306", "cidrs": ["0.0.0.0/0"]},
                {"ports": "3388-3390", "cidrs": ["::/0"]},
            ],
        })

        self.assertEqual([item["control_id"] for item in mappings], ["EC2.13", "EC2.14"])
        self.assertEqual([item["coverage"] for item in mappings], ["direct", "partial"])


class ScoreModelTests(unittest.TestCase):
    def test_score_uses_fixed_penalties_not_number_of_passed_checks(self):
        finding = Finding(
            "TEST", "High finding", "HIGH", "resource", "us-east-1",
            "description", "remediation",
        )
        report = ScanReport.start("123456789012")
        report.findings.append(finding)
        report.add_pass("TEST_PASS", "Passed", "one")
        score_with_one_pass = report.score
        for index in range(100):
            report.add_pass("TEST_PASS", "Passed", str(index))

        self.assertEqual(score_with_one_pass, 92)
        self.assertEqual(report.score, 92)

    def test_score_is_unavailable_for_incomplete_or_empty_scans(self):
        empty = ScanReport.start("123456789012")
        incomplete = ScanReport.start("123456789012")
        incomplete.add_pass("TEST_PASS", "Passed", "one")
        incomplete.add_error("s3", "ListBuckets", "AccessDenied")

        self.assertIsNone(empty.score)
        self.assertIsNone(incomplete.score)

    def test_report_exposes_score_model_and_control_mapping(self):
        report = ScanReport.start("123456789012")
        report.findings.append(Finding(
            "IAM_ROOT_MFA", "Root MFA missing", "CRITICAL", "root", None,
            "description", "remediation",
        ))

        data = report.to_dict()

        self.assertEqual(data["score"], 88)
        self.assertEqual(data["score_model"]["deductions"]["CRITICAL"], 12)
        self.assertEqual(data["findings"][0]["control_mappings"][0]["control_id"], "IAM.9")
        self.assertIn("not a compliance certification", data["score_note"])


if __name__ == "__main__":
    unittest.main()
