# CloudSentinel

CloudSentinel is an educational, read-only AWS security posture scanner. Version 0.6.0 checks selected controls for IAM, S3, CloudFront, Lambda, CloudTrail, GuardDuty, Security Hub, and EC2/VPC, then writes a JSON report.

## Current checks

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

The scanner does not retrieve S3 object contents, secret values, or access-key secret material. It does not modify AWS resources. The score is a simple project metric and is not an AWS or compliance score. A scan with API permission errors is incomplete, so inspect `errors` before relying on its score.

## Setup

Requirements: Python 3.10 or newer and AWS CLI credentials configured through a profile, environment or an attached role.

```bash
python -m venv .venv
source .venv/bin/activate       # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e .
```

Use an AWS identity with only the read permissions needed for the checks. The scanner calls STS `GetCallerIdentity` (which does not require an allow permission); S3 `ListAllMyBuckets`, `GetBucketLocation`, `GetBucketPublicAccessBlock`, `GetBucketPolicyStatus`, `GetEncryptionConfiguration`, and `GetBucketVersioning`; IAM `GetAccountSummary`, `ListUsers`, `ListMFADevices`, and `ListAccessKeys`; CloudFront `ListDistributions`; Lambda `ListFunctions`, `GetPolicy`, and `GetFunctionUrlConfig`; CloudTrail `DescribeTrails` and `GetTrailStatus`; EC2 `DescribeSecurityGroups`, `DescribeInstances`, `DescribeVolumes`, `DescribeVpcs`, and `DescribeFlowLogs`; GuardDuty `ListDetectors`, `GetDetector`, `ListFindings`, and `GetFindings`; Security Hub `DescribeHub` and `GetFindings`.

### Example IAM policy

The starter policy is in [`examples/cloudsentinel-readonly-policy.json`](examples/cloudsentinel-readonly-policy.json). Before using it, replace `123456789012` with your AWS account ID and change `us-east-1` if you scan another region. The policy grants no create, update, delete, or invoke actions. It scopes S3 bucket reads to buckets owned by the account and IAM user reads to that account; inventory APIs that require `Resource: "*"` are listed explicitly. Review the policy against the checks you enable and the AWS policy simulator before attaching it.

Run with your configured default credentials:

```bash
cloudsentinel scan --output reports/assessment.json
```

Or select a named profile:

```bash
cloudsentinel scan --profile spacecuriosity-readonly --region us-east-1 --output reports/assessment.json
```

Compare with a prior report and annotate documented exceptions:
  
```bash
cloudsentinel scan --baseline reports/previous.json --exceptions config/exceptions.json --output reports/current.json
```

Exception entries must use exact check IDs, resource identifiers, and regions, include a reason, and expire on a date in YYYY-MM-DD format. Active exceptions annotate matching findings; they do not remove findings from the report or change the score. Expired and stale exceptions are listed for review.

Change the age threshold for active access keys:

```bash
cloudsentinel scan --key-age-days 120
```

## Run tests

The unit tests use mocked service responses and do not contact AWS.

```bash
python -m unittest discover -s tests -v
```

## Control mappings

Mappings cite the current [AWS Security Hub CSPM control reference](https://docs.aws.amazon.com/securityhub/latest/userguide/securityhub-controls-reference.html). Each mapping in a finding includes a control ID, a `direct` or `partial` coverage label, a scope note, and its source URL. Partial mappings describe limited overlap; they do not claim that CloudSentinel implements the entire AWS control. A missing mapping means no direct relationship is asserted. The IAM access-key mapping is emitted only when the threshold is 90 days, and EC2 security-group mappings are emitted only for public SSH or RDP ingress.

| CloudSentinel check | AWS Security Hub CSPM control | Coverage |
| --- | --- | --- |
| Root MFA / IAM user MFA / 90-day access-key age | IAM.9 / IAM.19 / IAM.3 | Direct |
| S3 bucket public-access settings / versioning | S3.1 / S3.14 | Partial / direct |
| Public Lambda invoke policy | Lambda.1 | Partial |
| CloudFront viewer HTTPS / origin HTTPS / logging / minimum TLS | CloudFront.3 / .9 / .5 / .15 | Partial / direct / direct / partial |
| CloudTrail presence, multi-Region, delivery / log validation | CloudTrail.1 / .4 | Partial / direct |
| GuardDuty detector enabled | GuardDuty.1 | Direct |
| Public EC2 IPv4 / attached EBS encryption / VPC flow logs | EC2.9 / .3 / .6 | Direct / direct / partial |
| Public security-group SSH or RDP ingress | EC2.13 / .14 | Direct for exact ports; partial for wider ranges |

## Report

The JSON includes account ID, finding evidence, severity counts, checks that passed, API errors, completion time, the score model, and the project's heuristic score. Findings include `control_mappings` when a documented Security Hub relationship applies. Reports can also include a `comparison` section when `--baseline` is supplied and exact-resource exception annotations when `--exceptions` is supplied.

The score starts at 100 and subtracts 12 points per CRITICAL finding, 8 per HIGH, 4 per MEDIUM, 1 per LOW, and 0 per INFO finding. Passed checks do not dilute findings. The score is unavailable when a scan has API errors or no checks complete. It is a project heuristic, not an AWS or compliance score. Review findings against intended architecture before changing a resource. CloudFront-backed public data, for example, may be intentionally accessible through a distribution while the S3 origin remains private.

## Safety and limitations

- Read-only API calls are used by the current scanner modules.
- AWS API permissions determine coverage. Access denied responses are recorded as errors.
- S3 bucket and IAM user, MFA device, and access key inventories use Boto3 paginators. If a page fails, the scanner skips that incomplete inventory, records the error, and leaves the report unscored. Independent checks continue.
- The scanner inspects S3 and IAM account-wide, CloudFront distributions globally, and Lambda, CloudTrail, GuardDuty, Security Hub, and EC2/VPC in the selected region only.
- A bucket policy public classification and the account/bucket Block Public Access settings are separate controls. Review both findings and your intended access path.
- Framework names are pointers for future mapping work. This initial version has not been independently certified against a benchmark.

## Project structure

```text
cloudsentinel/
├── cloudsentinel/
│   ├── checks/
│   │   ├── cloudfront.py
│   │   ├── cloudtrail.py
│   │   ├── guardduty.py
│   │   ├── ec2.py
│   │   ├── iam.py
│   │   ├── lambda_checks.py
│   │   ├── s3.py
│   │   └── securityhub.py
│   ├── cli.py
│   ├── models.py
│   ├── reporting.py
│   └── scanner.py
├── tests/
│   ├── test_cloudfront.py
│   ├── test_cloudtrail.py
│   ├── test_reporting.py
│   ├── test_guardduty.py
│   ├── test_lambda_checks.py
│   └── test_securityhub.py
├── examples/
│   ├── cloudsentinel-exceptions.json
│   └── cloudsentinel-readonly-policy.json
└── pyproject.toml
```

## Planned next steps

1. Continue expanding coverage for remaining service permission failures and paginated inventories.
2. Refine framework mappings and scoring after the check catalog is established.

## License

MIT. See `LICENSE`.
