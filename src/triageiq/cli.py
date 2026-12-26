"""TriageIQ CLI entrypoint."""

import asyncio
import json
from pathlib import Path

import typer
from dotenv import load_dotenv
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn, MofNCompleteColumn

from triageiq import __version__
from triageiq.batch import (
    enrich_batch,
    enrich_single,
    extract_iocs_from_csv,
    extract_iocs_from_json,
)
from triageiq.cache import ProviderCache
from triageiq.detector import detect_ioc
from triageiq.models import IOCType
from triageiq.phishing import parse_eml, render_phishing_markdown
from triageiq.reporters import (
    render_batch_json,
    render_batch_markdown,
    render_json,
    render_markdown_ticket,
    render_verdict,
)
from triageiq.scoring import load_config
from triageiq.utils import AsyncRateLimiter

load_dotenv()

app = typer.Typer(
    name="triageiq",
    help="Automated Tier-1 SOC Alert Triage & IOC Enrichment CLI.",
    no_args_is_help=True,
)
err_console = Console(stderr=True)


def _get_cache(no_cache: bool, db_path: str, enabled: bool) -> ProviderCache | None:
    if no_cache or not enabled:
        return None
    return ProviderCache(db_path)


@app.command()
def enrich(
    ioc: str = typer.Argument(..., help="IOC to enrich (IP, domain, URL, or MD5/SHA1/SHA256 hash)."),
    json_out: bool = typer.Option(False, "--json", help="Output result as JSON."),
    markdown_out: bool = typer.Option(False, "--markdown", "-m", help="Output as a Markdown ticket note."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report output to a file."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass SQLite cache and fetch live data."),
    no_defang: bool = typer.Option(False, "--no-defang", help="Print raw IOC instead of defanging."),
) -> None:
    """Enrich a single IOC across configured threat intelligence providers."""
    parsed = detect_ioc(ioc)
    if parsed.ioc_type == IOCType.UNKNOWN:
        err_console.print(f"[red]Error:[/red] Could not recognize '{ioc}' as a valid IP, domain, URL, or hash.")
        raise typer.Exit(code=1)

    config = load_config()
    cache = _get_cache(no_cache, config.cache_db_path, config.cache_enabled)
    verdict = asyncio.run(
        enrich_single(ioc, config=config, cache=cache, rate_limiter=AsyncRateLimiter())
    )

    if json_out:
        text = render_json(verdict)
        if output:
            output.write_text(text, encoding="utf-8")
            typer.echo(f"Wrote JSON report to {output}")
        else:
            typer.echo(text)
    elif markdown_out or (output and output.suffix.lower() == ".md"):
        text = render_markdown_ticket(verdict, defang_output=not no_defang)
        if output:
            output.write_text(text, encoding="utf-8")
            typer.echo(f"Wrote Markdown ticket to {output}")
        else:
            typer.echo(text)
    else:
        render_verdict(verdict, defang_output=not no_defang)


@app.command()
def batch(
    input_file: Path = typer.Argument(..., exists=True, readable=True, help="CSV or JSON alert file."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file (.md or .json)."),
    fmt: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown or json."),
    column: str | None = typer.Option(None, "--column", "-c", help="CSV column or JSON key containing IOCs."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass SQLite cache and fetch live data."),
    no_defang: bool = typer.Option(False, "--no-defang", help="Print raw IOCs instead of defanging."),
) -> None:
    """Enrich a batch of IOCs from a CSV or JSON alert export."""
    suffix = input_file.suffix.lower()
    if suffix == ".csv":
        iocs = extract_iocs_from_csv(input_file, column=column)
    elif suffix == ".json":
        iocs = extract_iocs_from_json(input_file, key=column)
    else:
        err_console.print(f"[red]Error:[/red] Unsupported file extension '{suffix}'. Use .csv or .json.")
        raise typer.Exit(code=1)

    if not iocs:
        err_console.print("[yellow]Warning:[/yellow] No valid IOCs found in input file.")
        raise typer.Exit(code=0)

    config = load_config()
    cache = _get_cache(no_cache, config.cache_db_path, config.cache_enabled)

    with Progress(
        SpinnerColumn(),
        TextColumn("[bold blue]Enriching IOCs[/bold blue]"),
        BarColumn(),
        MofNCompleteColumn(),
        TextColumn("{task.description}"),
        console=err_console,
        transient=True,
    ) as progress:
        task_id = progress.add_task("", total=len(iocs))

        def _on_progress(done: int, total: int, ioc_val: str) -> None:
            progress.update(task_id, completed=done, description=f"[dim]{ioc_val[:24]}[/dim]")

        verdicts = asyncio.run(
            enrich_batch(iocs, config=config, cache=cache, on_progress=_on_progress)
        )

    chosen_fmt = fmt.lower()
    if output and output.suffix.lower() == ".json":
        chosen_fmt = "json"

    if chosen_fmt == "json":
        text = render_batch_json(verdicts)
    elif chosen_fmt == "markdown":
        text = render_batch_markdown(verdicts, defang_output=not no_defang)
    else:
        err_console.print(f"[red]Error:[/red] Unsupported format '{fmt}'. Use markdown or json.")
        raise typer.Exit(code=1)

    if output:
        output.write_text(text, encoding="utf-8")
        typer.echo(f"Processed {len(verdicts)} unique IOC(s). Report saved to {output}")
    else:
        typer.echo(text)


@app.command()
def phish(
    eml_file: Path = typer.Argument(..., exists=True, readable=True, help="Path to .eml email file."),
    output: Path | None = typer.Option(None, "--output", "-o", help="Write report to file (.md or .json)."),
    fmt: str = typer.Option("markdown", "--format", "-f", help="Output format: markdown or json."),
    no_cache: bool = typer.Option(False, "--no-cache", help="Bypass SQLite cache and fetch live data."),
    no_defang: bool = typer.Option(False, "--no-defang", help="Print raw IOCs instead of defanging."),
) -> None:
    """Analyze an .eml email for spoofing signals, attachment hashes, and malicious IOCs."""
    analysis = parse_eml(eml_file)
    if analysis.extracted_iocs:
        config = load_config()
        cache = _get_cache(no_cache, config.cache_db_path, config.cache_enabled)
        analysis.verdicts = asyncio.run(
            enrich_batch(analysis.extracted_iocs, config=config, cache=cache)
        )

    chosen_fmt = fmt.lower()
    if output and output.suffix.lower() == ".json":
        chosen_fmt = "json"

    if chosen_fmt == "json":
        text = json.dumps(analysis.to_dict(), indent=2)
    elif chosen_fmt == "markdown":
        text = render_phishing_markdown(analysis, defang_output=not no_defang)
    else:
        err_console.print(f"[red]Error:[/red] Unsupported format '{fmt}'. Use markdown or json.")
        raise typer.Exit(code=1)

    if output:
        output.write_text(text, encoding="utf-8")
        typer.echo(f"Analyzed {eml_file.name} ({len(analysis.extracted_iocs)} IOCs). Saved to {output}")
    else:
        typer.echo(text)


@app.command("cache-clear")
def cache_clear() -> None:
    """Clear all cached provider results from SQLite."""
    config = load_config()
    cache = ProviderCache(config.cache_db_path)
    removed = cache.clear()
    typer.echo(f"Cleared {removed} cached record(s) from {config.cache_db_path}.")


@app.command()
def version() -> None:
    """Show TriageIQ version."""
    typer.echo(f"TriageIQ v{__version__}")


if __name__ == "__main__":
    app()
