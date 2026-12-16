from __future__ import annotations

from datetime import datetime, timezone

from botocore.exceptions import BotoCoreError, ClientError

from cloudsentinel.checks.common import check
from cloudsentinel.models import Finding, ScanReport


def _error_code(exc: BotoCoreError | ClientError) -> str:
    if not isinstance(exc, ClientError):
        return type(exc).__name__
    return str(exc.response.get("Error", {}).get("Code", "Unknown"))


def scan_iam(iam, report: ScanReport, key_age_days: int = 90) -> None:
    """Inspect IAM identity hygiene using read-only API operations."""
    try:
        summary = iam.get_account_summary().get("SummaryMap", {})
        if "AccountAccessKeysPresent" in summary:
            present = summary["AccountAccessKeysPresent"]
            check(report, "IAM_ROOT_ACCESS_KEYS", "root", None, present == 0,
                  "Absence of root access keys", "CRITICAL",
                  "Migrate dependencies to roles and retire root access keys.",
                  access_keys_present=present)
        if summary.get("AccountMFAEnabled", 0) == 1:
            report.add_pass("IAM_ROOT_MFA", "Root account MFA is enabled", "root")
        else:
            report.findings.append(Finding(
                "IAM_ROOT_MFA", "Root account MFA is not enabled", "CRITICAL", "root", None,
                "The account summary reports that root MFA is disabled.",
                "Enable MFA for the root user and protect the root credentials.",
                {"account_mfa_enabled": summary.get("AccountMFAEnabled", 0)}, ["CIS AWS Foundations"],
            ))
    except (BotoCoreError, ClientError) as exc:
        report.add_error("iam", "GetAccountSummary", _error_code(exc))

    try:
        paginator = iam.get_paginator("list_users")
        users = [user for page in paginator.paginate() for user in page.get("Users", [])]
    except (BotoCoreError, ClientError) as exc:
        report.add_error("iam", "ListUsers", _error_code(exc))
        return

    now = datetime.now(timezone.utc)
    for user in users:
        username = user["UserName"]
        try:
            pages = iam.get_paginator("list_mfa_devices").paginate(UserName=username)
            mfa_devices = [item for page in pages for item in page.get("MFADevices", [])]
            if mfa_devices:
                report.add_pass("IAM_USER_MFA", "IAM user has MFA configured", username)
            else:
                report.findings.append(Finding(
                    "IAM_USER_MFA", "IAM user does not have MFA configured", "HIGH", username, None,
                    "No MFA device was returned for this IAM user.",
                    "Enable MFA for the user or migrate the identity to a centrally managed federated sign-in flow.",
                    {"user_created": user.get("CreateDate", "").isoformat() if user.get("CreateDate") else None},
                    ["CIS AWS Foundations"],
                ))
        except (BotoCoreError, ClientError) as exc:
            report.add_error("iam", f"ListMFADevices:{username}", _error_code(exc))

        try:
            pages = iam.get_paginator("list_access_keys").paginate(UserName=username)
            keys = [item for page in pages for item in page.get("AccessKeyMetadata", [])]
            for key in keys:
                if key.get("Status") != "Active":
                    continue
                created = key["CreateDate"]
                age = (now - created).days
                if age >= key_age_days:
                    report.findings.append(Finding(
                        "IAM_ACCESS_KEY_AGE", "Active IAM access key is old", "MEDIUM", username, None,
                        f"An active access key is {age} days old, meeting the configured threshold of {key_age_days} days.",
                        "Confirm the key is needed and rotate it using a planned, tested credential update.",
                        {"access_key_id_suffix": key["AccessKeyId"][-4:], "age_days": age, "threshold_days": key_age_days},
                        ["CIS AWS Foundations"],
                    ))
                else:
                    report.add_pass("IAM_ACCESS_KEY_AGE", "Active access key is below the age threshold", f"{username}:{key['AccessKeyId'][-4:]}")
        except (BotoCoreError, ClientError) as exc:
            report.add_error("iam", f"ListAccessKeys:{username}", _error_code(exc))


def scan_password_policy(iam, report: ScanReport) -> None:
    try:
        policy = iam.get_account_password_policy()["PasswordPolicy"]
    except (BotoCoreError, ClientError) as exc:
        if _error_code(exc) != "NoSuchEntity":
            report.add_error("iam", "GetAccountPasswordPolicy", _error_code(exc))
            return
        policy = None
    check(report, "IAM_CUSTOM_PASSWORD_POLICY", "account", None, policy is not None,
          "Custom IAM password policy", "LOW",
          "Evaluate the AWS default and define a custom policy for IAM console users if needed.",
          custom_policy=policy is not None)
    if policy is None:
        return
    length = policy["MinimumPasswordLength"]
    check(report, "IAM_PASSWORD_LENGTH", "account", None, length >= 14,
          "IAM minimum password length of 14 characters", "MEDIUM",
          "Set a minimum length of at least 14 characters for IAM user passwords.",
          minimum_length=length)
    history = policy.get("PasswordReusePrevention", 0)
    check(report, "IAM_PASSWORD_REUSE", "account", None, history >= 24,
          "IAM password history of 24 passwords", "LOW",
          "Review reuse controls and prevent reuse of the previous 24 passwords.",
          history_size=history)
    for check_id, field, label in (
        ("IAM_PASSWORD_UPPERCASE", "RequireUppercaseCharacters", "uppercase letters"),
        ("IAM_PASSWORD_LOWERCASE", "RequireLowercaseCharacters", "lowercase letters"),
        ("IAM_PASSWORD_NUMBERS", "RequireNumbers", "numbers"),
        ("IAM_PASSWORD_SYMBOLS", "RequireSymbols", "symbols"),
    ):
        required = policy.get(field, False)
        check(report, check_id, "account", None, required,
              f"IAM password requirement for {label}", "LOW",
              f"Review whether IAM console passwords should require {label}.",
              required=required)
