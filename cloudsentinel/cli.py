from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound
from rich.console import Console
from rich.table import Table

from cloudsentinel import __version__
from cloudsentinel.models import SEVERITIES
from cloudsentinel.reporting import apply_exceptions, compare_reports, load_baseline, load_exceptions
from cloudsentinel.scanner import run_scan

app = typer.Typer(help="Read-only AWS security posture scanner.", no_args_is_help=True)
console = Console()


@app.command()
def scan(
    profile: Optional[str] = typer.Option(None, "--profile", help="AWS shared-config profile. Uses the standard AWS credential chain when omitted."),
    region: Optional[str] = typer.Option(None, "--region", help="Default AWS region for regional service clients."),
    output: Path = typer.Option(Path("cloudsentinel-report.json"), "--output", "-o", help="Path for the JSON report."),
    pdf: Optional[Path] = typer.Option(None, "--pdf", help="Also write a PDF assessment to this path."),
    key_age_days: int = typer.Option(90, "--key-age-days", min=1, help="Report active IAM access keys at least this old."),
    baseline: Optional[Path] = typer.Option(None, "--baseline", help="Previous JSON report to compare with this scan."),
    exceptions: Optional[Path] = typer.Option(None, "--exceptions", help="JSON file of exact-resource, expiring finding exceptions."),
) -> None:
    """Run read-only AWS checks and optionally compare a baseline and annotate exceptions."""
    if pdf is not None and (pdf.resolve() == output.resolve() or
                            (pdf.exists() and output.exists() and pdf.samefile(output))):
        raise typer.BadParameter("Choose different PDF and JSON paths.")
    baseline_data = None
    exception_entries = None
    try:
        if baseline is not None:
            baseline_data = load_baseline(baseline)
        if exceptions is not None:
            exception_entries = load_exceptions(exceptions)
    except ValueError as exc:
        console.print(f"[red]Invalid report input:[/red] {exc}")
        raise typer.Exit(code=2)

    console.print(f"[bold cyan]CloudSentinel[/bold cyan] v{__version__}  [dim]read-only scan[/dim]")
    try:
        report = run_scan(profile=profile, region=region, key_age_days=key_age_days)
    except ProfileNotFound as exc:
        console.print(f"[red]AWS profile not found:[/red] {exc}")
        raise typer.Exit(code=2)
    except (BotoCoreError, ClientError) as exc:
        console.print(f"[red]Could not establish AWS identity:[/red] {exc.__class__.__name__}")
        console.print("Configure credentials through the standard AWS SDK credential chain, then retry.")
        raise typer.Exit(code=2)

    report_data = report.to_dict()
    if baseline_data is not None:
        try:
            report_data["comparison"] = compare_reports(report_data, baseline_data)
        except ValueError as exc:
            report.add_error("baseline", "AccountMismatch", str(exc))
            report_data = report.to_dict()
    if exception_entries is not None:
        report_data["exception_summary"] = apply_exceptions(report_data, exception_entries)

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report_data, indent=2, default=str) + "\n", encoding="utf-8")

    if pdf is not None:
        from cloudsentinel.pdf import write_pdf
        try:
            write_pdf(report_data, pdf)
        except OSError as exc:
            console.print(f"PDF export failed ({type(exc).__name__}). JSON saved to {output}", markup=False)
            raise typer.Exit(code=2) from exc
        console.print(f"PDF report: {pdf}", markup=False)

    table = Table(title=f"Account {report.account_id}")
    table.add_column("Severity")
    table.add_column("Findings", justify="right")
    for severity in SEVERITIES:
        count = sum(f.severity == severity for f in report.findings)
        table.add_row(severity, str(count))
    console.print(table)
    console.print(f"Checks passed: {len(report.passed_checks)}  |  Findings: {len(report.findings)}  |  Errors: {len(report_data['errors'])}")
    console.print(f"Score: {report.score if report.score is not None else 'not available'}  |  Report: {output}")
    if "comparison" in report_data:
        comparison = report_data["comparison"]
        console.print(f"Baseline: {comparison['new_count']} new, {comparison['resolved_count']} resolved, {comparison['retained_count']} retained, {comparison['unverified_count']} unverified")
    if "exception_summary" in report_data:
        summary = report_data["exception_summary"]
        console.print(f"Exceptions: {summary['matched']} matched, {summary['expired']} expired, {summary['stale']} stale")
    if report_data["errors"]:
        console.print("[yellow]Some checks could not complete. Review the errors section before interpreting the score.[/yellow]")


if __name__ == "__main__":
    app()
