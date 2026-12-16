"""Inspect instance and cluster settings without reporting endpoints or usernames."""
from cloudsentinel.checks.common import check, inventory


def _storage(report, db, resource, region, prefix):
    if "StorageEncrypted" in db:
        check(report, prefix + "_ENCRYPTION", resource, region, db["StorageEncrypted"],
              "RDS storage encryption", "HIGH",
              "Plan an encrypted snapshot migration and validate recovery before cutover.",
              encrypted=db["StorageEncrypted"])
    if "BackupRetentionPeriod" in db:
        days = db["BackupRetentionPeriod"]
        check(report, prefix + "_BACKUPS", resource, region, days >= 7,
              "RDS backup retention of at least seven days", "MEDIUM",
              "Review recovery objectives and retain automated backups for at least seven days.",
              retention_days=days, minimum_days=7)
    if "DeletionProtection" in db:
        check(report, prefix + "_DELETION_PROTECTION", resource, region, db["DeletionProtection"],
              "RDS deletion protection", "LOW",
              "Enable deletion protection for persistent databases.",
              deletion_protection=db["DeletionProtection"])


def scan_rds(client, report, region):
    instances = inventory(client, report, "rds", "describe_db_instances", "DBInstances")
    for db in instances:
        if db.get("Engine") in {"docdb", "neptune"}:
            continue
        resource = db["DBInstanceIdentifier"]
        if "PubliclyAccessible" in db:
            check(report, "RDS_PUBLIC_ACCESS", resource, region, not db["PubliclyAccessible"],
                  "RDS instance private addressing", "HIGH",
                  "Check network controls and disable public addressing unless required.",
                  publicly_accessible=db["PubliclyAccessible"])
        # Cluster members inherit backup and storage policy from the cluster.
        if db.get("DBClusterIdentifier"):
            continue
        _storage(report, db, resource, region, "RDS_INSTANCE")
        if "MultiAZ" in db and not db.get("ReadReplicaSourceDBInstanceIdentifier"):
            check(report, "RDS_MULTI_AZ", resource, region, db["MultiAZ"],
                  "RDS Multi-AZ availability", "LOW",
                  "Consider Multi-AZ failover for availability-sensitive workloads.",
                  multi_az=db["MultiAZ"])
        if "AutoMinorVersionUpgrade" in db and not db.get("Engine", "").startswith("custom-"):
            check(report, "RDS_MINOR_UPGRADES", resource, region, db["AutoMinorVersionUpgrade"],
                  "RDS automatic minor upgrades", "LOW",
                  "Enable automatic minor upgrades or document the manual patch schedule.",
                  automatic_minor_upgrades=db["AutoMinorVersionUpgrade"])

    for db in inventory(client, report, "rds", "describe_db_clusters", "DBClusters"):
        if db.get("Engine") not in {"docdb", "neptune"}:
            _storage(report, db, db["DBClusterIdentifier"], region, "RDS_CLUSTER")
