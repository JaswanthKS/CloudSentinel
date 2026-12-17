# Security policy

## Report a vulnerability

Review the [repository security page](https://github.com/JaswanthKS/CloudSentinel/security). If **Report a vulnerability** is available, use it to send a private report. Otherwise, open a public issue requesting a private contact channel. Leave all vulnerability details out of that issue.

Include the affected release, Python version, expected behavior, observed behavior and a minimal reproduction using fictional data in the private report. A mocked AWS response is usually enough. Never include credentials, real account identifiers, customer data or complete scan reports.

## Run a scan safely

- Scan only accounts you are authorized to assess. Prefer short-lived credentials and a dedicated role scoped to the required reads.
- Review [the example policy](examples/cloudsentinel-readonly-policy.json) before deploying it. Some configuration APIs return sensitive settings even when the report includes only a flag.
- Store reports and exception files privately. Resource names, configuration details and accepted risks can reveal infrastructure information.
- Read the errors section before comparing findings. Check that both scans cover the same region, account and permissions.
- If credentials were exposed, revoke them promptly and review access logs. Removing a file from the latest commit does not remove it from history.
