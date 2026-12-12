import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import Mock

from botocore.exceptions import ClientError

from cloudsentinel.checks.iam import scan_iam
from cloudsentinel.models import ScanReport


class IAMCheckTests(unittest.TestCase):
    def test_collects_users_from_multiple_pages_and_checks_key_age(self):
        now = datetime.now(timezone.utc)
        paginator = Mock()
        paginator.paginate.return_value = [
            {"Users": [{"UserName": "alice", "CreateDate": now}]},
            {"Users": [{"UserName": "bob", "CreateDate": now}]},
        ]
        client = Mock()
        client.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
        client.get_paginator.return_value = paginator
        client.list_mfa_devices.side_effect = lambda UserName: {
            "MFADevices": [{"SerialNumber": "device"}] if UserName == "bob" else []
        }
        client.list_access_keys.side_effect = lambda UserName: {
            "AccessKeyMetadata": (
                [{"AccessKeyId": "AKIA000000000000OLD1", "Status": "Active", "CreateDate": now - timedelta(days=120)}]
                if UserName == "alice"
                else [{"AccessKeyId": "AKIA000000000000NEW1", "Status": "Active", "CreateDate": now - timedelta(days=2)}]
            )
        }
        report = ScanReport.start("123456789012")

        scan_iam(client, report, key_age_days=90)

        self.assertEqual(paginator.paginate.call_count, 1)
        self.assertEqual(client.list_mfa_devices.call_count, 2)
        self.assertIn(("IAM_USER_MFA", "alice"), {(f.check_id, f.resource) for f in report.findings})
        self.assertIn(("IAM_ACCESS_KEY_AGE", "alice"), {(f.check_id, f.resource) for f in report.findings})
        self.assertNotIn(("IAM_USER_MFA", "bob"), {(f.check_id, f.resource) for f in report.findings})
        self.assertEqual(report.errors, [])

    def test_records_user_inventory_permission_failure(self):
        paginator = Mock()
        paginator.paginate.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "test"}}, "ListUsers"
        )
        client = Mock()
        client.get_account_summary.return_value = {"SummaryMap": {"AccountMFAEnabled": 1}}
        client.get_paginator.return_value = paginator
        report = ScanReport.start("123456789012")

        scan_iam(client, report)

        self.assertEqual(report.findings, [])
        self.assertEqual(report.errors, [{
            "service": "iam", "operation": "ListUsers", "message": "AccessDenied"
        }])


if __name__ == "__main__":
    unittest.main()
