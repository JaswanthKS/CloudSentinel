"""Rotation checks use metadata only."""
from cloudsentinel.checks.common import AWS_ERRORS, check, error_code, inventory


def scan_kms(client, report, region):
    for entry in inventory(client, report, "kms", "list_keys", "Keys"):
        key_id = entry["KeyId"]
        try:
            meta = client.describe_key(KeyId=key_id)["KeyMetadata"]
        except AWS_ERRORS as exc:
            report.add_error("kms", f"DescribeKey:{key_id}", error_code(exc))
            continue
        if (meta.get("KeyManager") != "CUSTOMER" or meta.get("KeyState") != "Enabled"
                or meta.get("Origin") != "AWS_KMS" or meta.get("CustomKeyStoreId")
                or meta.get("KeySpec") != "SYMMETRIC_DEFAULT"
                or meta.get("MultiRegionConfiguration", {}).get("MultiRegionKeyType") == "REPLICA"):
            continue
        try:
            enabled = client.get_key_rotation_status(KeyId=key_id)["KeyRotationEnabled"]
        except AWS_ERRORS as exc:
            report.add_error("kms", f"GetKeyRotationStatus:{key_id}", error_code(exc))
            continue
        check(report, "KMS_AUTO_ROTATION", key_id, region, enabled,
              "KMS automatic key rotation", "MEDIUM",
              "Enable automatic rotation for this eligible customer managed key.",
              rotation_enabled=enabled)


def scan_secrets(client, report, region):
    for item in inventory(client, report, "secretsmanager", "list_secrets", "SecretList"):
        if item.get("DeletedDate") or item.get("PrimaryRegion", region) != region:
            continue
        enabled = item.get("RotationEnabled", False)
        check(report, "SECRETS_AUTO_ROTATION", item["Name"], region, enabled,
              "Secrets Manager automatic rotation", "MEDIUM",
              "Review the owning service and configure rotation where supported.",
              rotation_enabled=enabled)
