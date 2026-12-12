import json
import unittest
from unittest.mock import Mock

from cloudsentinel.checks.lambda_checks import _allows_public_invoke, scan_lambda
from cloudsentinel.models import ScanReport


class LambdaCheckTests(unittest.TestCase):
    def test_detects_unconditional_public_invoke_statement(self):
        policy = '{"Statement":{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction"}}'
        self.assertTrue(_allows_public_invoke(policy))

    def test_detects_wildcards_in_action_and_aws_principal_list(self):
        policy = json.dumps({"Statement": [
            {"Effect": "Deny", "Principal": "*", "Action": "lambda:*"},
            {"Effect": "Allow", "Principal": {"AWS": ["*"]}, "Action": ["lambda:InvokeFunction*"]},
        ]})
        self.assertTrue(_allows_public_invoke(policy))

    def test_does_not_classify_condition_restricted_statement_as_public(self):
        policy = '{"Statement":{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction","Condition":{"StringEquals":{"AWS:SourceAccount":"123456789012"}}}}'
        self.assertFalse(_allows_public_invoke(policy))

    def test_ignores_malformed_or_unexpected_policy_shapes(self):
        for policy in ("not-json", "[]", '{"Statement":"invalid"}', '{"Statement":[null]}'):
            with self.subTest(policy=policy):
                self.assertFalse(_allows_public_invoke(policy))

    def test_flags_public_policy_and_unauthenticated_function_url(self):
        paginator = Mock()
        paginator.paginate.return_value = [{"Functions": [{"FunctionName": "demo", "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:demo"}]}]
        client = Mock()
        client.get_paginator.return_value = paginator
        client.get_policy.return_value = {"Policy": '{"Statement":{"Effect":"Allow","Principal":"*","Action":"lambda:InvokeFunction"}}', "RevisionId": "r1"}
        client.get_function_url_config.return_value = {"AuthType": "NONE", "FunctionUrl": "https://example.lambda-url.us-east-1.on.aws/"}
        report = ScanReport.start("123456789012")

        scan_lambda(client, report, "us-east-1")

        ids = {finding.check_id for finding in report.findings}
        self.assertEqual(ids, {"LAMBDA_PUBLIC_INVOKE", "LAMBDA_URL_AUTH"})


if __name__ == "__main__":
    unittest.main()
