from __future__ import annotations

import json
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any


def _finding_key(finding: dict[str, Any]) -> tuple[str, str, str | None]:
    return (
        str(finding.get("check_id", "")),
        str(finding.get("resource", "")),
        finding.get("region"),
    )


def _finding_summary(finding: dict[str, Any]) -> dict[str, Any]:
    return {
        "check_id": finding.get("check_id"),
        "title": finding.get("title"),
        "severity": finding.get("severity"),
        "resource": finding.get("resource"),
        "region": finding.get("region"),
    }


def load_baseline(path: Path) -> dict[str, Any]:
    """Load and validate a previous CloudSentinel JSON report."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read baseline report: {exc.__class__.__name__}") from exc

    if not isinstance(data, dict):
        raise ValueError("Baseline report must be a JSON object.")
    if not isinstance(data.get("account_id"), str) or not data["account_id"]:
        raise ValueError("Baseline report must include an account_id.")
    findings = data.get("findings")
    if not isinstance(findings, list):
        raise ValueError("Baseline report must include a findings list.")
    if any(not isinstance(item, dict) or not item.get("check_id") or not item.get("resource") for item in findings):
        raise ValueError("Every baseline finding must include check_id and resource.")
    return data


def compare_reports(current: dict[str, Any], baseline: dict[str, Any]) -> dict[str, Any]:
    """Compare findings by check ID, resource, and region."""
    if current.get("account_id") != baseline.get("account_id"):
        raise ValueError("Baseline account_id does not match the current scan.")

    previous = {_finding_key(item): item for item in baseline.get("findings", [])}
    latest = {_finding_key(item): item for item in current.get("findings", [])}
    previous_keys = set(previous)
    latest_keys = set(latest)

    new_findings = [_finding_summary(latest[key]) for key in sorted(latest_keys - previous_keys, key=lambda key: (key[0], key[1], key[2] or ""))]
    resolved_findings = [_finding_summary(previous[key]) for key in sorted(previous_keys - latest_keys, key=lambda key: (key[0], key[1], key[2] or ""))]
    unverified = []
    if current.get("errors"):
        unverified, resolved_findings = resolved_findings, []
    retained_keys = previous_keys & latest_keys
    severity_changes = [
        {
            "check_id": latest[key].get("check_id"),
            "resource": latest[key].get("resource"),
            "region": latest[key].get("region"),
            "previous_severity": previous[key].get("severity"),
            "current_severity": latest[key].get("severity"),
        }
        for key in sorted(retained_keys, key=lambda key: (key[0], key[1], key[2] or ""))
        if previous[key].get("severity") != latest[key].get("severity")
    ]

    return {
        "baseline_started_at": baseline.get("started_at"),
        "new_count": len(new_findings),
        "unverified_count": len(unverified),
        "unverified_findings": unverified,
        "resolved_count": len(resolved_findings),
        "retained_count": len(retained_keys),
        "severity_change_count": len(severity_changes),
        "new_findings": new_findings,
        "resolved_findings": resolved_findings,
        "severity_changes": severity_changes,
    }


def load_exceptions(path: Path) -> list[dict[str, str | None]]:
    """Load an exact-resource exception file and reject ambiguous entries."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"Could not read exceptions file: {exc.__class__.__name__}") from exc

    if not isinstance(data, dict) or not isinstance(data.get("exceptions"), list):
        raise ValueError("Exceptions file must contain an exceptions list.")

    entries: list[dict[str, str | None]] = []
    seen: set[tuple[str, str, str | None]] = set()
    for entry in data["exceptions"]:
        if not isinstance(entry, dict):
            raise ValueError("Each exception must be a JSON object.")
        check_id = entry.get("check_id")
        resource = entry.get("resource")
        region = entry.get("region")
        reason = entry.get("reason")
        expires_on = entry.get("expires_on")
        if not all(isinstance(value, str) and value.strip() for value in (check_id, resource, reason, expires_on)):
            raise ValueError("Each exception requires non-empty check_id, resource, reason, and expires_on fields.")
        if any(marker in value for value in (check_id, resource) for marker in ("*", "?")):
            raise ValueError("Exceptions must target an exact check_id and resource; wildcards are not allowed.")
        if region is not None and (not isinstance(region, str) or not region.strip()):
            raise ValueError("Exception region must be a non-empty region string or null.")
        try:
            parsed_expiry = date.fromisoformat(expires_on)
            if parsed_expiry.isoformat() != expires_on:
                raise ValueError
        except ValueError as exc:
            raise ValueError("Exception expires_on must use YYYY-MM-DD format.") from exc

        key = (check_id, resource, region)
        if key in seen:
            raise ValueError("Duplicate exception target found.")
        seen.add(key)
        entries.append({
            "check_id": check_id,
            "resource": resource,
            "region": region,
            "reason": reason.strip(),
            "expires_on": expires_on,
        })
    return entries


def apply_exceptions(
    report: dict[str, Any],
    entries: list[dict[str, str | None]],
    today: date | None = None,
) -> dict[str, int]:
    """Annotate matching findings and retain expired or stale exception records."""
    current_date = today or datetime.now(timezone.utc).date()
    findings = report.get("findings", [])
    active_keys = {_finding_key(item) for item in findings}
    counts = {"matched": 0, "expired": 0, "stale": 0}
    exception_records: list[dict[str, str | None]] = []

    for entry in entries:
        key = (entry["check_id"], entry["resource"], entry.get("region"))
        expires_on = date.fromisoformat(entry["expires_on"])
        if expires_on < current_date:
            status = "expired"
            counts["expired"] += 1
        elif key in active_keys:
            status = "active"
            counts["matched"] += 1
            for finding in findings:
                if _finding_key(finding) == key:
                    finding["exception"] = {
                        "reason": entry["reason"],
                        "expires_on": entry["expires_on"],
                    }
        else:
            status = "stale"
            counts["stale"] += 1

        exception_records.append({
            "check_id": entry["check_id"],
            "resource": entry["resource"],
            "region": entry.get("region"),
            "reason": entry["reason"],
            "expires_on": entry["expires_on"],
            "status": status,
        })

    report["exceptions"] = exception_records
    report["exception_summary"] = counts
    return counts
