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
from cloudsentinel.scanner import run_scan

app = typer.Typer(help="Read-only AWS security posture scanner.", no_args_is_help=True)
console = Console()


@app.command()
def scan(
    profile: Optional[str] = typer.Option(None, "--profile", help="AWS shared-config profile. Uses the standard AWS credential chain when omitted."),
    region: Optional[str] = typer.Option(None, "--region", help="Default AWS region for regional service clients."),
    output: Path = typer.Option(Path("cloudsentinel-report.json"), "--output", "-o", help="Path for the JSON report."),
    key_age_days: int = typer.Option(90, "--key-age-days", min=1, help="Report active IAM access keys at least this old."),
) -> None:
    """Run read-only checks for IAM, S3, CloudFront, Lambda, CloudTrail, GuardDuty, Security Hub, and EC2/VPC."""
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

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report.to_dict(), indent=2, default=str) + "\n", encoding="utf-8")

    table = Table(title=f"Account {report.account_id}")
    table.add_column("Severity")
    table.add_column("Findings", justify="right")
    for severity in SEVERITIES:
        count = sum(f.severity == severity for f in report.findings)
        table.add_row(severity, str(count))
    console.print(table)
    console.print(f"Checks passed: {len(report.passed_checks)}  |  Findings: {len(report.findings)}  |  Errors: {len(report.errors)}")
    console.print(f"Score: {report.score if report.score is not None else 'not available'}  |  Report: {output}")
    if report.errors:
        console.print("[yellow]Some checks could not complete. Review the errors section before interpreting the score.[/yellow]")


if __name__ == "__main__":
    app()
