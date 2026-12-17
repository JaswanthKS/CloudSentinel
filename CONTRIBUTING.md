# Contributing to CloudSentinel

For security issues, follow [the security policy](SECURITY.md). For a bug report, include the version, expected result and a small fictional example.

## Local checks

From the repository root, create a Python 3.10+ virtual environment and activate it as described in the [quick start](README.md#quick-start).

```bash
python -m pip install -e .
python -m unittest discover -s tests -v
python examples/demo.py
cloudsentinel --help
```

These commands require no AWS credentials. The demo overwrites its own files in `reports/demo/`. Keep real reports and credentials out of Git.

## Adding a check

1. Add the service logic under `cloudsentinel/checks/` and connect it in `scanner.py`. Use read operations and request only the metadata needed.
2. Test passing and failing configurations, denied access and missing fields. Test pagination for inventory APIs. A failed read must not become a pass or a finding about an unknown configuration.
3. Use stable check IDs, resource names and regions for baseline comparisons. Keep evidence minimal. Explain the remediation and any limits of the check.
4. Update coverage documentation and the example IAM policy if needed. Explain any new permissions. Map controls only where the evidence supports the documented scope.

Open a pull request describing the behavior change, test results and any effect on existing baselines. CI runs the offline suite on three Python versions and builds the Docker image.
