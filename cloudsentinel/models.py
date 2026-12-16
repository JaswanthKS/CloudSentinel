from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any

from cloudsentinel import __version__
from cloudsentinel.frameworks import controls_for


SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
SCORE_DEDUCTIONS = {"CRITICAL": 12, "HIGH": 8, "MEDIUM": 4, "LOW": 1, "INFO": 0}


@dataclass
class Finding:
    check_id: str
    title: str
    severity: str
    resource: str
    region: str | None
    description: str
    remediation: str
    evidence: dict[str, Any] = field(default_factory=dict)
    frameworks: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ScanReport:
    account_id: str
    started_at: str
    findings: list[Finding] = field(default_factory=list)
    passed_checks: list[dict[str, str]] = field(default_factory=list)
    errors: list[dict[str, str]] = field(default_factory=list)

    @classmethod
    def start(cls, account_id: str) -> "ScanReport":
        return cls(account_id=account_id, started_at=datetime.now(timezone.utc).isoformat())

    def add_pass(self, check_id: str, title: str, resource: str) -> None:
        self.passed_checks.append({"check_id": check_id, "title": title, "resource": resource})

    def add_error(self, service: str, operation: str, message: str) -> None:
        self.errors.append({"service": service, "operation": operation, "message": message})

    @property
    def score(self) -> int | None:
        if self.errors or not (self.findings or self.passed_checks):
            return None
        deductions = sum(SCORE_DEDUCTIONS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - deductions)

    def to_dict(self) -> dict[str, Any]:
        counts = {severity: sum(f.severity == severity for f in self.findings) for severity in SEVERITIES}
        return {
            "tool": {"name": "CloudSentinel", "version": __version__},
            "account_id": self.account_id,
            "started_at": self.started_at,
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "score": self.score,
            "coverage": {"checks_passed": len(self.passed_checks), "findings": len(self.findings), "errors": len(self.errors)},
            "severity_counts": counts,
            "findings": [
                {
                    **asdict(finding),
                    "control_mappings": controls_for(finding.check_id, finding.evidence),
                }
                for finding in self.findings
            ],
            "passed_checks": self.passed_checks,
            "errors": self.errors,
            "score_model": {
                "name": "CloudSentinel finding penalty v1",
                "deductions": SCORE_DEDUCTIONS,
                "errors_make_score_unavailable": True,
            },
            "score_note": "Project heuristic: start at 100 and subtract the documented points per finding. Passed checks do not dilute findings. The score is unavailable when checks fail or no checks complete; it is not a compliance certification or an AWS Security Hub score.",
        }
