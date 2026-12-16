"""Offline SDK contract tests for CloudSentinel v0.7."""
import json
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import boto3
from botocore.stub import Stubber

from cloudsentinel import __version__
from cloudsentinel.checks.config import scan_config
from cloudsentinel.checks.ec2 import scan_ebs_default, scan_instances
from cloudsentinel.checks.iam import scan_iam, scan_password_policy
from cloudsentinel.checks.rds import scan_rds
from cloudsentinel.checks.rotation import scan_kms, scan_secrets
from cloudsentinel.checks.s3 import _bucket_controls
from cloudsentinel.models import ScanReport
from cloudsentinel.scanner import run_scan

REGION = "us-east-1"
ACCOUNT = "123456789012"
POLICY = dict(MinimumPasswordLength=14, PasswordReusePrevention=24, RequireNumbers=True,
              RequireUppercaseCharacters=True, RequireLowercaseCharacters=True, RequireSymbols=True)
KEY = dict(KeyManager="CUSTOMER", KeyState="Enabled", Origin="AWS_KMS", KeySpec="SYMMETRIC_DEFAULT")


class ExpansionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.session = boto3.Session(aws_access_key_id="offline", aws_secret_access_key="offline",
                                    region_name=REGION)

    def setUp(self):
        self.report = ScanReport.start(ACCOUNT)

    def client(self, name):
        client = self.session.client(name)
        stub = Stubber(client)
        stub.activate()
        self.addCleanup(stub.deactivate)
        self.addCleanup(stub.assert_no_pending_responses)
        return client, stub

    def failures(self):
        return {f.check_id for f in self.report.findings}

    def test_password_policy_at_threshold(self):
        iam, stub = self.client("iam")
        stub.add_response("get_account_password_policy", {"PasswordPolicy": POLICY}, {})
        scan_password_policy(iam, self.report)
        self.assertEqual(len(self.report.passed_checks), 7)
        self.assertEqual(self.report.score, 100)

    def test_weak_policy_and_root_key(self):
        iam, stub = self.client("iam")
        stub.add_response("get_account_password_policy", {"PasswordPolicy": {
            "MinimumPasswordLength": 13, "PasswordReusePrevention": 23}}, {})
        stub.add_response("get_account_summary", {"SummaryMap": {
            "AccountAccessKeysPresent": 1, "AccountMFAEnabled": 1}}, {})
        stub.add_response("list_users", {"Users": []}, {})
        scan_password_policy(iam, self.report)
        scan_iam(iam, self.report)
        self.assertEqual(self.failures(), {
            "IAM_PASSWORD_LENGTH", "IAM_PASSWORD_REUSE", "IAM_PASSWORD_UPPERCASE",
            "IAM_PASSWORD_LOWERCASE", "IAM_PASSWORD_NUMBERS", "IAM_PASSWORD_SYMBOLS",
            "IAM_ROOT_ACCESS_KEYS",
        })

    def test_default_policy_is_one_finding(self):
        iam, stub = self.client("iam")
        stub.add_client_error("get_account_password_policy", "NoSuchEntity")
        scan_password_policy(iam, self.report)
        self.assertEqual(self.failures(), {"IAM_CUSTOM_PASSWORD_POLICY"})
        self.assertEqual(self.report.errors, [])

    def test_denied_policy_is_not_default(self):
        iam, stub = self.client("iam")
        stub.add_client_error("get_account_password_policy", "AccessDenied")
        scan_password_policy(iam, self.report)
        self.assertFalse(self.failures())
        self.assertIsNone(self.report.score)

    def test_paginated_databases_and_cluster_members(self):
        rds, stub = self.client("rds")
        storage = dict(StorageEncrypted=False, BackupRetentionPeriod=6, DeletionProtection=False)
        db = dict(DBInstanceIdentifier="standalone", Engine="postgres", PubliclyAccessible=True,
                  MultiAZ=False, AutoMinorVersionUpgrade=False, MasterUsername="omit-me", **storage)
        stub.add_response("describe_db_instances", {"DBInstances": [db], "Marker": "page2"}, {})
        member = dict(db, DBClusterIdentifier="cluster", DBInstanceIdentifier="member",
                      PubliclyAccessible=False)
        stub.add_response("describe_db_instances", {"DBInstances": [
            member, dict(db, Engine="docdb"), dict(db, Engine="neptune")]}, {"Marker": "page2"})
        stub.add_response("describe_db_clusters", {"DBClusters": [
            dict(DBClusterIdentifier="cluster", Engine="aurora-mysql", **storage)]}, {})
        scan_rds(rds, self.report, REGION)
        self.assertEqual(len(self.report.findings), 9)
        self.assertEqual(len(self.failures()), 9)
        self.assertEqual(len(self.report.passed_checks), 1)
        self.assertNotIn("omit-me", json.dumps(self.report.to_dict()))

    def test_partial_inventory_is_discarded_but_clusters_continue(self):
        rds, stub = self.client("rds")
        stub.add_response("describe_db_instances", {"DBInstances": [
            {"DBInstanceIdentifier": "partial", "PubliclyAccessible": True}], "Marker": "next"})
        stub.add_client_error("describe_db_instances", "AccessDenied", "omit-me")
        stub.add_response("describe_db_clusters", {"DBClusters": [
            {"DBClusterIdentifier": "cluster", "BackupRetentionPeriod": 7}]})
        scan_rds(rds, self.report, REGION)
        self.assertFalse(self.failures())
        self.assertEqual(self.report.passed_checks[0]["check_id"], "RDS_CLUSTER_BACKUPS")
        self.assertEqual(self.report.errors[0]["operation"], "DescribeDBInstances")
        self.assertNotIn("omit-me", json.dumps(self.report.to_dict()))
        self.assertIsNone(self.report.score)

    def test_ineligible_keys_skipped_and_denial_isolated(self):
        kms, stub = self.client("kms")
        variants = [dict(KeyManager="AWS"), dict(KeyState="Disabled"), dict(Origin="EXTERNAL"),
                    dict(KeySpec="RSA_2048"), dict(CustomKeyStoreId="cks-1234567890abcdef0"),
                    dict(MultiRegionConfiguration={"MultiRegionKeyType": "REPLICA"}), {}, {}]
        ids = ["key-" + str(i) for i in range(len(variants))]
        stub.add_response("list_keys", {"Keys": [{"KeyId": key} for key in ids]}, {})
        for key, change in zip(ids, variants):
            stub.add_response("describe_key", {"KeyMetadata": dict(KEY, KeyId=key, **change)},
                              {"KeyId": key})
            if key == ids[-2]:
                stub.add_client_error("get_key_rotation_status", "AccessDeniedException",
                                      expected_params={"KeyId": key})
            if key == ids[-1]:
                stub.add_response("get_key_rotation_status", {"KeyRotationEnabled": False},
                                  {"KeyId": key})
        scan_kms(kms, self.report, REGION)
        self.assertEqual(self.failures(), {"KMS_AUTO_ROTATION"})
        self.assertEqual(self.report.findings[0].resource, ids[-1])
        self.assertEqual(len(self.report.errors), 1)
        self.assertIsNone(self.report.score)

    def test_secret_metadata_only_and_no_replicas(self):
        sm, stub = self.client("secretsmanager")
        stub.add_response("list_secrets", {"SecretList": [
            {"Name": "primary", "Description": "omit-me"},
            {"Name": "replica", "PrimaryRegion": "eu-west-1"}], "NextToken": "page2"}, {})
        stub.add_response("list_secrets", {"SecretList": [
            {"Name": "rotated", "RotationEnabled": True}]}, {"NextToken": "page2"})
        scan_secrets(sm, self.report, REGION)
        self.assertEqual(self.failures(), {"SECRETS_AUTO_ROTATION"})
        self.assertEqual(len(self.report.passed_checks), 1)
        self.assertNotIn("omit-me", json.dumps(self.report.to_dict()))

    def test_config_stopped_failed_and_no_delivery(self):
        cfg, stub = self.client("config")
        stub.add_response("describe_configuration_recorder_status", {"ConfigurationRecordersStatus": [
            {"name": "example", "recording": False, "lastStatus": "Failure"},
            {"name": "linked", "recording": True, "servicePrincipal": "example.amazonaws.com"}]})
        stub.add_response("describe_delivery_channels", {})
        scan_config(cfg, self.report, REGION)
        self.assertEqual(self.failures(), {"CONFIG_RECORDING", "CONFIG_RECORDER_STATUS",
                                           "CONFIG_DELIVERY_CHANNEL"})

    def test_config_pending_is_not_success_or_failure(self):
        cfg, stub = self.client("config")
        stub.add_response("describe_configuration_recorder_status", {"ConfigurationRecordersStatus": [
            {"name": "example", "recording": True, "lastStatus": "Pending"}]})
        stub.add_client_error("describe_delivery_channels", "AccessDenied")
        scan_config(cfg, self.report, REGION)
        self.assertEqual(len(self.report.passed_checks), 1)
        self.assertFalse(self.failures())
        self.assertIsNone(self.report.score)

    def test_s3_absent_controls(self):
        s3, stub = self.client("s3")
        stub.add_client_error("get_bucket_ownership_controls", "OwnershipControlsNotFoundError")
        stub.add_response("get_bucket_logging", {}, {"Bucket": "test-bucket"})
        _bucket_controls(s3, self.report, "test-bucket", REGION)
        self.assertEqual(self.failures(), {"S3_OWNER_ENFORCED", "S3_ACCESS_LOGGING"})

    def test_s3_denial_does_not_claim_controls_are_missing(self):
        s3, stub = self.client("s3")
        for method in ("get_bucket_ownership_controls", "get_bucket_logging"):
            stub.add_client_error(method, "AccessDenied")
        _bucket_controls(s3, self.report, "test-bucket", REGION)
        self.assertEqual(len(self.report.errors), 2)
        self.assertFalse(self.failures())

    def test_private_instances_and_disabled_metadata_endpoint(self):
        ec2, stub = self.client("ec2")
        stub.add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": False})
        stub.add_response("describe_instances", {"Reservations": [{"Instances": [
            {"InstanceId": "i-1", "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "optional"}},
            {"InstanceId": "i-2", "MetadataOptions": {"HttpEndpoint": "disabled", "HttpTokens": "optional"}},
            {"InstanceId": "i-3", "MetadataOptions": {"HttpEndpoint": "enabled", "HttpTokens": "required"}},
        ]}]})
        scan_ebs_default(ec2, self.report, REGION)
        scan_instances(ec2, self.report, REGION)
        self.assertEqual(self.failures(), {"EC2_IMDSV2", "EC2_EBS_DEFAULT_ENCRYPTION"})
        self.assertEqual(len(self.report.passed_checks), 1)

    def test_policy_only_contains_read_actions(self):
        path = Path(__file__).resolve().parents[1] / "examples/cloudsentinel-readonly-policy.json"
        actions = set()
        for statement in json.loads(path.read_text())["Statement"]:
            value = statement["Action"]
            actions.update(value if isinstance(value, list) else [value])
        for action in actions:
            self.assertTrue(action.split(":")[1].startswith(("Get", "List", "Describe")))
            self.assertNotIn("*", action)
        self.assertNotIn("secretsmanager:GetSecretValue", actions)
        self.assertNotIn("s3:GetObject", actions)
        self.assertTrue({"kms:GetKeyRotationStatus", "rds:DescribeDBClusters",
                         "secretsmanager:ListSecrets", "config:DescribeDeliveryChannels"} <= actions)

    @patch("cloudsentinel.scanner.boto3.Session")
    def test_all_services_denied(self, factory):
        from botocore.exceptions import ClientError
        def deny(*args, **kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "Read")
        sts = Mock()
        sts.get_caller_identity.return_value = {"Account": ACCOUNT}
        factory.return_value.client.side_effect = lambda name, **kw: sts if name == "sts" else deny()
        report = run_scan(region=REGION)
        self.assertEqual(len(report.errors), 12)
        self.assertIsNone(report.score)
        self.assertEqual(report.to_dict()["tool"]["version"], __version__)

    def test_scan_routes_new_checks_and_excludes_sensitive_metadata(self):
        # Supply every service with a real SDK client. Stub all calls, including STS.
        clients = {}
        stubs = {}
        for name in ("sts", "iam", "s3", "cloudfront", "lambda", "cloudtrail", "guardduty",
                     "securityhub", "ec2", "rds", "kms", "secretsmanager", "config"):
            clients[name], stubs[name] = self.client(name)
        stubs["sts"].add_response("get_caller_identity", {"Account": ACCOUNT})
        stubs["iam"].add_response("get_account_password_policy", {"PasswordPolicy": POLICY})
        stubs["iam"].add_response("get_account_summary", {"SummaryMap": {
            "AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1}})
        stubs["iam"].add_response("list_users", {"Users": []})
        stubs["s3"].add_response("list_buckets", {"Buckets": []}, {"MaxBuckets": 1000})
        stubs["cloudfront"].add_client_error("list_distributions", "AccessDenied")
        stubs["lambda"].add_response("list_functions", {"Functions": []})
        stubs["cloudtrail"].add_response("describe_trails", {"trailList": []})
        stubs["guardduty"].add_response("list_detectors", {"DetectorIds": []})
        stubs["securityhub"].add_client_error("describe_hub", "AccessDeniedException")
        stubs["ec2"].add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": True})
        for operation in ("security_groups", "instances", "volumes", "vpcs", "flow_logs"):
            stubs["ec2"].add_response("describe_" + operation, {})
        stubs["rds"].add_response("describe_db_instances", {"DBInstances": [
            {"DBInstanceIdentifier": "demo", "PubliclyAccessible": True, "MasterUsername": "omit-me"}
        ]})
        stubs["rds"].add_response("describe_db_clusters", {})
        stubs["kms"].add_response("list_keys", {"Keys": [{"KeyId": "example"}]})
        stubs["kms"].add_response("describe_key", {"KeyMetadata": dict(KEY, KeyId="example")})
        stubs["kms"].add_response("get_key_rotation_status", {"KeyRotationEnabled": True})
        stubs["secretsmanager"].add_response("list_secrets", {"SecretList": [
            {"Name": "example", "RotationEnabled": False, "Description": "omit-me"}]})
        stubs["config"].add_response("describe_configuration_recorder_status", {})
        stubs["config"].add_response("describe_delivery_channels", {})
        with patch("cloudsentinel.scanner.boto3.Session") as session:
            session.return_value.client.side_effect = lambda name, **kw: clients[name]
            result = run_scan(region=REGION).to_dict()
        self.assertIsNone(result["score"])
        self.assertNotIn("omit-me", json.dumps(result))
        self.assertTrue({"RDS_PUBLIC_ACCESS", "SECRETS_AUTO_ROTATION", "CONFIG_RECORDING"}
                        <= {f["check_id"] for f in result["findings"]})
        self.assertTrue({"IAM_ROOT_ACCESS_KEYS", "EC2_EBS_DEFAULT_ENCRYPTION", "KMS_AUTO_ROTATION"}
                        <= {p["check_id"] for p in result["passed_checks"]})
