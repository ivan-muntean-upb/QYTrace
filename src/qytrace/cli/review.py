"""Review local evidence without starting the tool manager or a pipeline."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated, Any

import typer
from rich.table import Table
from rich.text import Text

from qytrace.cli.app import app
from qytrace.logging import console
from qytrace.review import InputError, review
from qytrace.review.output import save, sections


def _display(result: dict[str, Any]) -> None:
    badge = "SYNTHETIC DEMO" if result["demo"] else "LOCAL FILES"
    console.print(Text(f"QYTrace   /   OFFLINE REVIEW   /   {badge}", style="bold cyan"))
    for title, rows in sections(result):
        grid = Table(
            title=title,
            title_justify="left",
            box=None,
            show_header=False,
            title_style="bold cyan",
            padding=(0, 1),
        )
        grid.add_column(style="dim", max_width=27)
        grid.add_column(overflow="fold")
        for label, value in rows:
            grid.add_row(Text(label), Text(value))
        console.print()
        console.print(grid)
    if result["notes"]:
        console.print("\n[bold yellow]Reading the evidence[/bold yellow]")
        for line in result["notes"]:
            console.print(Text(f"• {line}"))
    console.print("[dim]Local files only · No requests replayed · Revocation not checked[/dim]")


@app.command("review")
def review_cmd(
    cert: Annotated[
        Path | None, typer.Option(help="Leaf-first PEM chain or one DER certificate.")
    ] = None,
    name: Annotated[
        str | None, typer.Option(help="Expected identity for offline verification.")
    ] = None,
    roots: Annotated[
        Path | None, typer.Option(help="Explicit trust bundle instead of certifi.")
    ] = None,
    at: Annotated[
        str | None, typer.Option(help="Certificate evaluation time, ISO 8601 with timezone.")
    ] = None,
    show_names: Annotated[
        bool, typer.Option("--show-names", help="Include certificate common names in output.")
    ] = False,
    har: Annotated[Path | None, typer.Option(help="Local sanitized browser HAR file.")] = None,
    events: Annotated[
        Path | None, typer.Option(help="Optional local browser annotations for this HAR.")
    ] = None,
    openapi: Annotated[
        Path | None, typer.Option(help="Local OpenAPI 3.0/3.1 JSON or YAML for the HAR.")
    ] = None,
    strict_contract: Annotated[
        bool,
        typer.Option(
            "--strict-contract",
            help="Exit 1 for mismatches, incomplete checks or zero matched entries.",
        ),
    ] = False,
    access: Annotated[
        Path | None,
        typer.Option("--access", help="A second account's HAR, compared with --har (IDOR check)."),
    ] = None,
    markers_a: Annotated[
        Path | None,
        typer.Option(
            "--markers-a",
            help='JSON {"markers": [...]}: strings only account A (--har) should see.',
        ),
    ] = None,
    markers_b: Annotated[
        Path | None,
        typer.Option("--markers-b", help="The same for account B (--access)."),
    ] = None,
    compare: Annotated[Path | None, typer.Option(help="Previously saved review.json.")] = None,
    output: Annotated[
        Path | None, typer.Option("--save", help="Save JSON and HTML in a NEW directory.")
    ] = None,
    json_out: Annotated[bool, typer.Option("--json", help="Write only JSON to stdout.")] = False,
    demo: Annotated[bool, typer.Option("--demo", help="Review bundled synthetic files.")] = False,
) -> None:
    """Review saved certificates and your own browser session offline. Try --demo."""
    try:
        if strict_contract and not demo and openapi is None:
            raise InputError("--strict-contract requires --openapi or --demo.")
        result = review(
            cert=cert,
            name=name,
            roots=roots,
            at=at,
            show_names=show_names,
            har=har,
            events=events,
            openapi=openapi,
            access=access,
            markers_a=markers_a,
            markers_b=markers_b,
            compare=compare,
            demo=demo,
        )
        if output is not None:
            save(result, output)
    except InputError as exc:
        typer.echo(f"Review: {exc}", err=True)
        raise typer.Exit(2) from None
    if json_out:
        typer.echo(json.dumps(result, allow_nan=False))
    else:
        _display(result)
        if output is not None:
            console.print(
                "[bold green]Saved review.json and review.html in the new directory.[/bold green]"
            )

    if strict_contract:
        contract = result["contract"]
        if not contract["matched_entries"] or contract["mismatches"] or contract["incomplete"]:
            raise typer.Exit(1)


def _optional_path(question: str) -> str:
    return str(typer.prompt(question, default="", show_default=False)).strip()


def interactive_review() -> None:
    """Local review action for users already in the interactive launcher."""
    console.print("[bold cyan]Offline review[/bold cyan]   Enter a local path without quotes.")
    cert = _optional_path("Certificate file (optional)")
    har = _optional_path("Browser HAR (optional)")
    if not cert and not har:
        console.print("[dim]No files selected.[/dim]")
        return
    spec = access = markers_a = markers_b = ""
    if har:
        spec = _optional_path("OpenAPI JSON or YAML (optional)")
        access = _optional_path("Second account's HAR, to compare access (optional)")
    if access:
        console.print(
            '[dim]Marker files list strings only one account should see: {"markers": ["..."]}[/dim]'
        )
        markers_a = _optional_path("Markers of the first account (optional)")
        markers_b = _optional_path("Markers of the second account (optional)")
    name = None
    if cert:
        name = (
            str(typer.prompt("Expected host (optional)", default="", show_default=False)).strip()
            or None
        )
    review_cmd(
        cert=Path(cert).expanduser() if cert else None,
        har=Path(har).expanduser() if har else None,
        openapi=Path(spec).expanduser() if spec else None,
        access=Path(access).expanduser() if access else None,
        markers_a=Path(markers_a).expanduser() if markers_a else None,
        markers_b=Path(markers_b).expanduser() if markers_b else None,
        name=name,
    )
