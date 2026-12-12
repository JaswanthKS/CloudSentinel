from __future__ import annotations

import fnmatch
import json

from botocore.exceptions import ClientError

from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: ClientError) -> str:
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def _allows_public_invoke(policy_text: str) -> bool:
    try:
        policy = json.loads(policy_text)
    except (TypeError, json.JSONDecodeError):
        return False
    if not isinstance(policy, dict):
        return False

    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    if not isinstance(statements, list):
        return False

    invoke_targets = {"lambda:invokefunction", "lambda:invokefunctionurl"}
    for statement in statements:
        if not isinstance(statement, dict):
            continue
        principal = statement.get("Principal")
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if not isinstance(actions, list):
            continue
        public_principal = principal == "*" or (
            isinstance(principal, dict)
            and any(
                value == "*" or (isinstance(value, list) and "*" in value)
                for value in principal.values()
            )
        )
        invoke_action = any(
            isinstance(action, str)
            and any(fnmatch.fnmatchcase(target, action.casefold()) for target in invoke_targets)
            for action in actions
        )
        if statement.get("Effect") == "Allow" and public_principal and invoke_action and not statement.get("Condition"):
            return True
    return False


def scan_lambda(client, report: ScanReport, region: str) -> None:
    """Inspect Lambda resource policies and function URL authentication in one region."""
    try:
        paginator = client.get_paginator("list_functions")
        functions = [function for page in paginator.paginate() for function in page.get("Functions", [])]
    except ClientError as exc:
        report.add_error("lambda", "ListFunctions", _error_code(exc))
        return

    for function in functions:
        name = function.get("FunctionName", "unknown")
        arn = function.get("FunctionArn", name)
        try:
            response = client.get_policy(FunctionName=name)
            policy_text = response.get("Policy", "{}")
            if _allows_public_invoke(policy_text):
                report.findings.append(Finding(
                    "LAMBDA_PUBLIC_INVOKE", "Lambda resource policy allows public invocation", "HIGH", arn, region,
                    "A resource-policy statement allows an invoke action to a wildcard principal without a condition.",
                    "Restrict the principal and add source restrictions appropriate to the intended caller.",
                    {"function_name": name, "policy_version": response.get("RevisionId")},
                    ["AWS Foundational Security Best Practices"],
                ))
            else:
                report.add_pass("LAMBDA_PUBLIC_INVOKE", "No unconditional wildcard invoke grant found", arn)
        except ClientError as exc:
            code = _error_code(exc)
            if code in {"ResourceNotFoundException", "ResourceNotFound"}:
                report.add_pass("LAMBDA_PUBLIC_INVOKE", "No function resource policy is attached", arn)
            else:
                report.add_error("lambda", f"GetPolicy:{name}", code)

        try:
            url_config = client.get_function_url_config(FunctionName=name)
            auth_type = url_config.get("AuthType")
            if auth_type == "NONE":
                report.findings.append(Finding(
                    "LAMBDA_URL_AUTH", "Lambda function URL does not require AWS authentication", "HIGH", arn, region,
                    "The function URL uses AuthType NONE. Its resource policy still affects access, so review the complete exposure path.",
                    "Use AWS_IAM authentication or document and restrict the public endpoint with appropriate controls.",
                    {"function_name": name, "auth_type": auth_type, "url": url_config.get("FunctionUrl")},
                    ["AWS Foundational Security Best Practices"],
                ))
            else:
                report.add_pass("LAMBDA_URL_AUTH", "Lambda function URL requires AWS authentication", arn)
        except ClientError as exc:
            code = _error_code(exc)
            if code in {"ResourceNotFoundException", "ResourceNotFound"}:
                report.add_pass("LAMBDA_URL_AUTH", "No function URL is configured", arn)
            else:
                report.add_error("lambda", f"GetFunctionUrlConfig:{name}", code)
