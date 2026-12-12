# CloudSentinel

CloudSentinel is an educational, read-only AWS security posture scanner. The initial version checks selected IAM identity controls and S3 bucket settings, then writes a JSON report.

## Current checks

| Check ID | What it inspects | Initial severity |
| --- | --- | --- |
| `IAM_ROOT_MFA` | Root account MFA status | Critical when missing |
| `IAM_USER_MFA` | MFA device attached to IAM users | High when missing |
| `IAM_ACCESS_KEY_AGE` | Active IAM access keys at or above a configurable age | Medium |
| `S3_PUBLIC_ACCESS_BLOCK` | Four bucket-level S3 Block Public Access settings | High when incomplete |
| `S3_POLICY_PUBLIC` | AWS's bucket-policy public classification | Critical when public |
| `S3_ENCRYPTION` | Default S3 server-side encryption configuration | Medium when missing |
| `S3_VERSIONING` | S3 bucket versioning | Low when disabled |

The scanner does not retrieve S3 object contents, secret values, or access-key secret material. It does not modify AWS resources. The score is a simple project metric and is not an AWS or compliance score. A scan with API permission errors is incomplete, so inspect `errors` before relying on its score.

## Setup

Requirements: Python 3.10 or newer and AWS CLI credentials configured through a profile, environment or an attached role.

```bash
python -m venv .venv
source .venv/bin/activate       # Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -e .
```

Use an AWS identity with only the read permissions needed for the checks. The scanner calls STS `GetCallerIdentity`; S3 `ListAllMyBuckets`, `GetBucketLocation`, `GetPublicAccessBlock`, `GetBucketPolicyStatus`, `GetEncryptionConfiguration`, and `GetBucketVersioning`; IAM `GetAccountSummary`, `ListUsers`, `ListMFADevices`, and `ListAccessKeys`.

Run with your configured default credentials:

```bash
cloudsentinel scan --output reports/assessment.json
```

Or select a named profile:

```bash
cloudsentinel scan --profile spacecuriosity-readonly --region us-east-1 --output reports/assessment.json
```

Change the age threshold for active access keys:

```bash
cloudsentinel scan --key-age-days 120
```

## Report

The JSON includes account ID, finding evidence, severity counts, checks that passed, API errors, a completion time, and the project's score. Review findings against intended architecture before changing a resource. CloudFront-backed public data, for example, may be intentionally accessible through a distribution while the S3 origin remains private.

## Safety and limitations

- Read-only API calls are used by the current scanner modules.
- AWS API permissions determine coverage. Access denied responses are recorded as errors.
- The first version scans S3 bucket settings and IAM identities only. It does not yet inspect CloudFront, Lambda, EC2/VPC, CloudTrail, GuardDuty, or Security Hub.
- A bucket policy public classification and the account/bucket Block Public Access settings are separate controls. Review both findings and your intended access path.
- Framework names are pointers for future mapping work. This initial version has not been independently certified against a benchmark.

## Project structure

```text
cloudsentinel/
├── cloudsentinel/
│   ├── checks/
│   │   ├── iam.py
│   │   └── s3.py
│   ├── cli.py
│   ├── models.py
│   └── scanner.py
└── pyproject.toml
```

## Planned next steps

1. Add unit tests using mocked AWS APIs, including permission failures and edge cases.
2. Add CloudFront, Lambda and CloudTrail checks.
3. Add historical scan comparison and documented exception handling.
4. Refine framework mappings and scoring after the check catalog is established.

## License

MIT. See `LICENSE`.

