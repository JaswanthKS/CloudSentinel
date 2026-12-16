# CloudSentinel

**Read-only AWS security posture scanner for the command line** · v0.6.0 · Python 3.10+ · [MIT license](LICENSE)

CloudSentinel uses Boto3 to review an AWS account for issues such as missing MFA, public S3 bucket policies and unencrypted EBS volumes. It prints a severity summary and writes a JSON report with evidence, remediation guidance and selected AWS Security Hub control references.

Use a previous report to see which findings appeared, disappeared or changed severity. Document accepted risks with expiring exceptions while keeping the original findings and score visible.

## Quick start

Clone the repository and create a virtual environment.

```bash
git clone https://github.com/JaswanthKS/CloudSentinel.git
cd CloudSentinel
python -m venv .venv
```

Activate it with `source .venv/bin/activate` on macOS or Linux, or `.\.venv\Scripts\Activate.ps1` in Windows PowerShell. Then install the CLI and inspect the options.

```bash
python -m pip install -e .
cloudsentinel --help
```

**Try it offline.** The unit tests use mocked service responses and require no AWS credentials.

```bash
python -m unittest discover -s tests -v
```

### Run an authorized scan

Review the [example read-only IAM policy](examples/cloudsentinel-readonly-policy.json). Replace the example account ID and region, review the resource scopes and use a dedicated identity with only the required permissions. The scanner calls STS to identify the account before running checks.

With default Boto3 credentials, save a first report.

```bash
cloudsentinel --output reports/first.json
```

To use a named profile, replace `audit-readonly` with your profile name.

```bash
cloudsentinel --profile audit-readonly --region us-east-1 --output reports/assessment.json
```

| Option | Default or behavior |
| --- | --- |
| `--profile` | Standard Boto3 credential chain |
| `--region` | Session region, then `us-east-1` |
| `--output`, `-o` | `cloudsentinel-report.json` in the current directory. Existing files are overwritten. |
| `--key-age-days` | Flag active IAM keys at least 90 days old. Minimum value is 1. |
| `--baseline` | Optional previous JSON report for the same account |
| `--exceptions` | Optional JSON file of expiring exceptions |

## Read the report

Check `errors` first. A scan can write a report and exit successfully even when individual AWS calls fail. Keep reports private because they include account IDs, resource names and configuration details.

For example, if a bucket has versioning disabled and every other check passes, the report includes the following fields. This excerpt uses fictional data.

```json
{
  "score": 99,
  "findings": [
    {
      "check_id": "S3_VERSIONING",
      "severity": "LOW",
      "resource": "example-archive",
      "region": "us-east-1",
      "evidence": { "status": "Disabled" }
    }
  ],
  "errors": []
}
```

The score starts at 100 and stops at zero. Each critical finding deducts 12 points, high 8, medium 4, low 1 and informational 0. A scan with errors or no completed checks returns `null`. This project score does not establish compliance.

### Compare scans and document exceptions

Run again with the same account, region and permissions. Use a separate output file to preserve the baseline.

```bash
cloudsentinel --baseline reports/first.json --exceptions examples/cloudsentinel-exceptions.json --output reports/current.json
```

The `comparison` section groups findings by check ID, resource and region. It lists new and resolved findings, counts retained findings and records severity changes. A missing finding can also mean that coverage changed. Review both reports for errors before treating it as fixed.

The [exception template](examples/cloudsentinel-exceptions.json) starts empty. Copy it to a private file and add entries like this one. Match the report's region exactly, including `null` for global findings.

```json
{
  "exceptions": [
    {
      "check_id": "S3_VERSIONING",
      "resource": "example-archive",
      "region": "us-east-1",
      "reason": "Temporary export bucket scheduled for removal",
      "expires_on": "2027-01-31"
    }
  ]
}
```

The `exception_summary` counts matched, expired and stale entries. Exceptions annotate findings without changing the score.

## Coverage

IAM and S3 checks run account-wide. CloudFront checks cover global distributions. The remaining checks run in one selected region per invocation.

| Service | Checks |
| --- | --- |
| IAM | Root MFA, IAM user MFA, age of active user access keys |
| S3 | Bucket-level public access blocks, public bucket policy classification, default encryption, versioning |
| CloudFront | Viewer HTTPS policy, custom origin protocol, access logging, minimum TLS for custom domains |
| Lambda | Unconditional wildcard invoke grants, function URL authentication |
| CloudTrail | Trail presence, active logging, multi-region setting, log-file validation |
| GuardDuty | Detector presence and status, active high-severity findings summary |
| Security Hub | Hub status, active high-severity findings summary |
| EC2/VPC | Internet-open security-group ingress, public IPv4 indicators, EBS encryption, default VPC presence, VPC Flow Logs |

CloudSentinel reads configuration and finding metadata. It does not modify AWS resources, download S3 objects or retrieve secret access keys. S3 public access checks cover bucket settings and policy status. Review account-level settings separately.

## Control mappings

Mappings cite the current [AWS Security Hub CSPM control reference](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html). Each mapping in a finding includes a control ID, a `direct` or `partial` coverage label, a scope note, and its source URL. Partial mappings describe limited overlap. They do not claim that CloudSentinel implements the entire AWS control. A missing mapping means no direct relationship is asserted. The IAM access-key mapping is emitted only when the threshold is 90 days, and EC2 security-group mappings are emitted only for public SSH or RDP ingress.

| CloudSentinel check | AWS Security Hub CSPM control | Coverage |
| --- | --- | --- |
| Root MFA / IAM user MFA / 90-day access-key age | IAM.9 / IAM.19 / IAM.3 | Direct |
| S3 bucket public-access settings / versioning | S3.1 / S3.14 | Partial / direct |
| Public Lambda invoke policy | Lambda.1 | Partial |
| CloudFront viewer HTTPS / origin HTTPS / logging / minimum TLS | CloudFront.3 / .9 / .5 / .15 | Partial / direct / direct / partial |
| CloudTrail presence, multi-Region, delivery / log validation | CloudTrail.1 / .4 | Partial / direct |
| GuardDuty detector enabled | GuardDuty.1 | Direct |
| Public EC2 IPv4 / attached EBS encryption / VPC flow logs | EC2.9 / .3 / .6 | Direct / direct / partial |
| Public security-group SSH or RDP ingress | EC2.13 / .14 | Direct for exact ports, partial for wider ranges |


S3 bucket listings and IAM user, MFA device and access key listings use Boto3 paginators. If a page fails, the scanner skips that incomplete inventory, records an error and continues independent checks.

## Explore the code

- [CLI](cloudsentinel/cli.py) and [scan orchestration](cloudsentinel/scanner.py)
- [Service checks](cloudsentinel/checks/) and [unit tests](tests/)
- [Report model and scoring](cloudsentinel/models.py), [comparisons and exceptions](cloudsentinel/reporting.py) and [control mappings](cloudsentinel/frameworks.py)

## Roadmap

- Expand service coverage toward 50+ checks and test more partial failures.
- Add PDF reports alongside JSON.
- Package the CLI for Docker and automate testing with GitHub Actions.
