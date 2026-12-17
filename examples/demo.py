"""Run two real EC2 checks against fictional responses. No AWS session is created."""
import json
from pathlib import Path
from unittest.mock import Mock, patch

from typer.testing import CliRunner

from cloudsentinel import cli
from cloudsentinel.checks.ec2 import scan_ebs_default, scan_security_groups
from cloudsentinel.models import ScanReport


def assessment(public_ssh: bool) -> ScanReport:
    report = ScanReport.start("000000000000 (fictional)")
    ec2 = Mock()
    ssh = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
           "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}
    groups = [
        {"GroupId": "sg-demo-admin", "VpcId": "vpc-demo",
         "IpPermissions": [ssh] if public_ssh else []},
        {"GroupId": "sg-demo-private", "VpcId": "vpc-demo", "IpPermissions": []},
    ]
    ec2.get_paginator.return_value.paginate.return_value = [{"SecurityGroups": groups}]
    ec2.get_ebs_encryption_by_default.return_value = {"EbsEncryptionByDefault": False}
    scan_security_groups(ec2, report, "us-east-1")
    scan_ebs_default(ec2, report, "us-east-1")
    return report


def main():
    folder = Path("reports/demo")
    folder.mkdir(parents=True, exist_ok=True)
    baseline = folder / "before.json"
    baseline.write_text(json.dumps(assessment(False).to_dict(), indent=2), encoding="utf-8")
    print("Offline demo  /  Fictional EC2 responses")
    with patch.object(cli, "run_scan", return_value=assessment(True)):
        result = CliRunner().invoke(cli.app, [
            "--baseline", str(baseline), "-o", str(folder / "sample.json"),
            "--pdf", str(folder / "sample.pdf"),
        ])
    print(result.output, end="")
    if result.exit_code:
        raise SystemExit(result.exit_code)


if __name__ == "__main__":
    main()
