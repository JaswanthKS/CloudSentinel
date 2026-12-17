# CloudSentinel

[![Offline checks](https://github.com/JaswanthKS/CloudSentinel/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/JaswanthKS/CloudSentinel/actions/workflows/ci.yml)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-326994)](pyproject.toml)
[![Tests at v0.8.1](https://img.shields.io/badge/v0.8.1-68%20tests-08766b)](tests/)
[![MIT license](https://img.shields.io/badge/license-MIT-536477)](LICENSE)

CloudSentinel is a read-only Python CLI for reviewing AWS security settings. It detects **53 types of findings across 12 service groups**, compares scans over time and exports evidence to JSON and a PDF summary.

[Sample PDF](docs/sample.pdf) · [JSON evidence](docs/sample.json) · [Coverage](#coverage) · [Installation](#quick-start) · [Latest release](https://github.com/JaswanthKS/CloudSentinel/releases/latest)

## What changed since the last scan?

In this fictional example, a new security group rule allows SSH from any IPv4 address. The regional EBS encryption default was already off. CloudSentinel identifies the new rule separately so the reviewer can investigate the change first.

![Animated CLI output for a fictional scan with one new finding, one retained finding and zero errors](docs/demo.gif)

After [installing the CLI](#quick-start), run `python examples/demo.py` from the repository root. The demo runs the security group and EBS checks against mocked EC2 responses without AWS credentials. It writes a baseline and two sample reports in `reports/demo/`. Repeating the demo replaces those three files.

The example score is **88/100**. Public SSH deducts eight points and the disabled EBS encryption default deducts four. If a check fails because the scanner lacks access, the score is unavailable. Missing findings from a partial scan stay unverified.

## Architecture

```mermaid
flowchart TD
    A["CLI options and AWS profile"] --> B["Boto3 session and STS identity"]
    B --> C["Global checks · IAM, S3, CloudFront"]
    B --> D["Regional checks · nine service groups"]
    C --> E["Findings, passes and errors"]
    D --> E
    E --> F["Score and control mappings"]
    F --> G["Compare scans and annotate risks"]
    H["Optional baseline and exceptions"] --> G
    G --> I["JSON evidence"]
    G --> J["Optional PDF summary"]
    G --> K["Terminal summary"]
```

A live scan uses one selected region plus account-wide checks. CloudSentinel writes reports locally. Review the evidence and resource context before making changes. The scanner does not remediate resources.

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
| `--pdf` | Optional path for a PDF summary alongside JSON |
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

The `comparison` section groups findings by check ID, resource and region. It lists new and resolved findings, counts retained findings and records severity changes. When the current scan has errors, missing findings appear under `unverified_findings` instead of counting as resolved. Even without errors, a change in scope can make findings disappear. Review both reports for errors before treating it as fixed.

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

**53 distinct finding types across 12 service groups.** The count excludes inventory-only passes. The number of checks that run depends on permissions, available resources and applicable settings.

**Upgrading from 0.8.0?** Discard earlier CloudFront logging findings until verified. The distribution list omits logging status. The scanner now reads the legacy setting through `cloudfront:GetDistributionConfig`. Review the new distribution-scoped permission in the example policy before granting it. This API can return sensitive origin settings. The logging check writes only the status as evidence. Missing permission leaves the score unavailable. Verify standard logging v2 separately.

**Upgrading from 0.6.0?** Review the [updated read-only policy](examples/cloudsentinel-readonly-policy.json) before scanning. New reads include IAM password policy, S3 ownership and access logging, regional EBS defaults, RDS, KMS, Secrets Manager and AWS Config. Replace both the region conditions and the region in the KMS key ARN. Missing permissions can make a scan incomplete and its score unavailable. Create a fresh baseline after upgrading because new checks can flag existing configurations.

IAM and S3 checks run account-wide. CloudFront checks cover global distributions. The remaining checks run in one selected region per invocation.

| Service | Checks |
| --- | --- |
| IAM (11) | Root MFA and root access keys, user MFA and active key age, custom password policy, minimum length, reuse prevention, uppercase, lowercase, numbers and symbols |
| S3 (6) | Bucket public access blocks, policy status, default encryption, versioning, object ownership and server access logging |
| CloudFront (4) | Viewer HTTPS policy, custom origin protocol, legacy access logging, minimum TLS for custom domains |
| Lambda (2) | Unconditional wildcard invoke grants, function URL authentication |
| CloudTrail (4) | Trail presence, active logging, multi-region setting, log-file validation |
| GuardDuty (3) | Detector presence and status, active high-severity findings summary |
| Security Hub (2) | Hub status, active high-severity findings summary |
| EC2/VPC (7) | Public ingress, public IPv4, EBS volume encryption, default VPC, flow logs, IMDSv2 and regional EBS encryption defaults |
| RDS (9) | Instance public addressing, Multi-AZ and minor upgrades, plus encryption, backup retention and deletion protection for standalone instances and clusters |
| KMS (1) | Automatic rotation for eligible customer managed keys |
| Secrets Manager (1) | Automatic rotation flag on primary secrets |
| AWS Config (3) | Customer-managed recording, last recorder status and delivery channel presence |

### Interpreting the new checks

- The IAM password checks use project targets of 14 characters and 24 prior passwords. Review these preferences against your own policy. An absent custom policy produces one finding. It does not imply that IAM has no password requirements.
- The RDS retention target is seven days. Cluster members inherit storage checks from their cluster. Public addressing alone does not establish reachability. Multi-AZ and automatic upgrades are review points that depend on workload requirements.
- KMS checks skip disabled keys, replicas, imported material, custom key stores, asymmetric keys and AWS managed keys. Secrets Manager checks configuration only. CloudSentinel never calls GetSecretValue. Reports contain secret names, so protect them like other resource identifiers.
- A pending AWS Config status is neither a success nor a failure. Delivery channel presence does not prove successful delivery. S3 server access logging is separate from CloudTrail data events.
- These new checks have no automatic compliance certification or unverified control mappings. Review evidence and remediation before making changes.

CloudSentinel reads configuration and finding metadata. It does not modify AWS resources, download S3 objects or retrieve secret access keys. S3 public access checks cover bucket settings and policy status. Review account-level settings separately.

## Control mappings

Mappings cite the current [AWS Security Hub CSPM control reference](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html). Each mapping in a finding includes a control ID, a `direct` or `partial` coverage label, a scope note, and its source URL. Partial mappings describe limited overlap. They do not claim that CloudSentinel implements the entire AWS control. A missing mapping means no direct relationship is asserted. The IAM access-key mapping is emitted only when the threshold is 90 days, and EC2 security-group mappings are emitted only for public SSH or RDP ingress.

| CloudSentinel check | AWS Security Hub CSPM control | Coverage |
| --- | --- | --- |
| Root MFA / IAM user MFA / 90-day access-key age | IAM.9 / IAM.19 / IAM.3 | Direct |
| S3 bucket public-access settings / versioning | S3.1 / S3.14 | Partial / direct |
| Public Lambda invoke policy | Lambda.1 | Partial |
| CloudFront viewer HTTPS / origin HTTPS / logging / minimum TLS | CloudFront.3 / .9 / .5 / .15 | Partial / direct / partial / partial |
| CloudTrail presence, multi-Region, delivery / log validation | CloudTrail.1 / .4 | Partial / direct |
| GuardDuty detector enabled | GuardDuty.1 | Direct |
| Public EC2 IPv4 / attached EBS encryption / VPC flow logs | EC2.9 / .3 / .6 | Direct / direct / partial |
| Public security-group SSH or RDP ingress | EC2.13 / .14 | Direct for exact ports, partial for wider ranges |


RDS, KMS, Secrets Manager, S3 bucket and IAM user, MFA device and access key listings use Boto3 paginators. If a page fails, the scanner skips that incomplete inventory, records an error and continues independent checks.

## Explore the code

- [CLI](cloudsentinel/cli.py) and [scan orchestration](cloudsentinel/scanner.py)
- [Service checks](cloudsentinel/checks/) and [unit tests](tests/)
- [Report model and scoring](cloudsentinel/models.py), [comparisons and exceptions](cloudsentinel/reporting.py) and [control mappings](cloudsentinel/frameworks.py)

## PDF reports and scan coverage

Run `cloudsentinel -o reports/assessment.json --pdf reports/assessment.pdf` to create both files from one scan. Keep both private. The PDF includes resource identifiers, remediation, mapped controls, accepted risk dates and any scan failures. JSON retains the detailed evidence. Use separate output paths and keep earlier baselines in separate files.

The Security Hub check treats a missing hub or an explicit AWS subscription message for the scanned account as a regional finding. Other access failures leave the score unavailable. The scanner never enables paid services.

## Docker

Build with `docker build -t cloudsentinel .`. Run `docker run --rm --network none cloudsentinel --help` for an offline check. The image runs as UID 10001 by default. The example below uses your Linux user ID so reports belong to you. Supply short-lived credentials through the environment only for an authorized scan.

```bash
mkdir -p reports
docker run --rm --user "$(id -u):$(id -g)" \
  -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  -v "$PWD/reports:/reports" cloudsentinel --region us-east-1 \
  -o /reports/assessment.json --pdf /reports/assessment.pdf
```

GitHub Actions runs mocked tests on Python 3.10, 3.12 and 3.13 and checks the container CLI without AWS credentials. Live regional coverage and IAM policy scope still need validation in a dedicated test account.

## Project resources

- [Contributing and running tests](CONTRIBUTING.md)
- [Security policy and private reporting](SECURITY.md)
- [Offline demo source](examples/demo.py)
