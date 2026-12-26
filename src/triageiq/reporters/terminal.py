"""Rich terminal reporter for TriageIQ."""

from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from triageiq.detector import defang
from triageiq.models import Verdict

_VERDICT_STYLES = {
    "MALICIOUS": "bold red",
    "SUSPICIOUS": "bold yellow",
    "BENIGN": "bold green",
    "INTERNAL": "bold cyan",
    "UNKNOWN": "bold grey62",
    "UNAVAILABLE": "bold magenta",
}

_INFO_PROVIDERS = {"geoip_whois", "local", "allowlist"}


def render_verdict(verdict: Verdict, *, defang_output: bool = True, console: Console | None = None) -> None:
    """Render a triage verdict and provider breakdown to the terminal."""
    out = console or Console()
    display_ioc = defang(verdict.ioc.value) if defang_output else verdict.ioc.value
    style = _VERDICT_STYLES.get(verdict.label, "bold white")

    header = (
        f"[bold]IOC:[/bold] {display_ioc}  "
        f"[bold]Type:[/bold] {verdict.ioc.ioc_type.value.upper()}\n"
        f"[bold]Verdict:[/bold] [{style}]{verdict.label}[/{style}]  "
        f"[bold]Score:[/bold] {verdict.score}/100  "
        f"[bold]Confidence:[/bold] {verdict.confidence}"
    )
    if verdict.label == "UNKNOWN":
        header += (
            "\n[dim]Note: No provider had data on this IOC. Absence of evidence is not evidence of safety.[/dim]"
            "\n[bold]Recommended Next Step:[/bold] (1) Submit the file/IOC to a sandbox or manual analysis, "
            "(2) re-check after 24-48 hours since new IOCs often have no reputation data yet, and "
            "(3) investigate the source of the alert manually."
        )
    if verdict.mitre_techniques:
        tags = ", ".join(f"{t['id']} ({t['name']})" for t in verdict.mitre_techniques)
        header += f"\n[bold]MITRE ATT&CK:[/bold] {tags}"
    out.print(Panel(header, title="TriageIQ Enrichment", border_style="blue"))

    if not verdict.results:
        return

    table = Table(show_header=True, header_style="bold cyan")
    table.add_column("Provider", style="bold")
    table.add_column("Status", width=10)
    table.add_column("Score", justify="right", width=7)
    table.add_column("Details")

    for res in verdict.results:
        if res.ok:
            if not res.has_data:
                status = "[grey62]NO DATA[/grey62]"
                score_str = "-"
            elif res.provider in _INFO_PROVIDERS:
                status = "[cyan]INFO[/cyan]"
                score_str = "-"
            else:
                status = "[green]OK[/green]"
                score_str = f"{res.normalized_score}"
            details = res.summary
            if res.cached:
                details += " [dim](cached)[/dim]"
        elif res.error and "not configured" in res.error:
            status = "[dim]SKIPPED[/dim]"
            score_str = "-"
            details = f"[dim]{res.error}[/dim]"
        else:
            status = "[red]ERROR[/red]"
            score_str = "-"
            details = res.error or "Lookup failed"
        table.add_row(res.provider, status, score_str, details)

    out.print(table)
