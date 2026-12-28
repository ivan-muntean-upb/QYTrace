"""Dependency inventory in the terminal, with a separate path-free JSON view."""

from __future__ import annotations

import json
import os
import shlex
from pathlib import Path

import typer
from rich.console import Group, RenderableType
from rich.table import Table
from rich.text import Text

from qytrace.cli.app import app
from qytrace.cli.common import Prompt, _clear_screen, _is_interactive
from qytrace.config import load_settings
from qytrace.core.dependencies import Dependency, Inventory, inventory
from qytrace.core.workspace import open_manager
from qytrace.exceptions import QYTraceError
from qytrace.hud import ByWidth, Flow, HudFrame, Pane, hud_table, keycap
from qytrace.logging import console
from qytrace.manager.packages import FORMATS, inspect_package

_STYLES = {"ready": "ok", "blocked": "err", "missing": "warn", "review": "warn"}


def _load() -> Inventory:
    manager = open_manager(load_settings())
    try:
        return inventory(manager)
    finally:
        manager.close()


def _short(path: str) -> str:
    prefix = str(Path.home()) + os.sep
    return "~" + os.sep + path[len(prefix) :] if path.startswith(prefix) else path


def _counts(rows: tuple[Dependency, ...]) -> str:
    return f"{sum(row.state == 'ready' for row in rows)}/{len(rows)} ready"


def _rows(rows: tuple[Dependency, ...], offset: int, issues: bool) -> RenderableType:
    visible = [(i, item) for i, item in enumerate(rows, offset + 1) if not issues or item.issue]
    if not visible:
        return Text("  No issues in this group." if issues else "  No entries.", style="muted")

    def view(width: int) -> Table:
        table = hud_table()
        table.add_column("#", width=2, justify="right", style="muted")
        table.add_column("name", style="tool", no_wrap=True, max_width=22 if width > 70 else 13)
        table.add_column("state", no_wrap=True)
        if width >= 66:
            table.add_column("source", style="muted", no_wrap=True)
        if width >= 76:
            table.add_column("version", max_width=14, no_wrap=True)
        table.add_column("detail", ratio=1, overflow="fold")
        for number, dep in visible:
            status = Text("■ " + dep.state, style=_STYLES[dep.state])
            fields = [Text(str(number)), Text(dep.name), status]
            if width >= 66:
                fields.append(Text(dep.source))
            if width >= 76:
                fields.append(Text(dep.version or "—"))
            detail = dep.reason
            if dep.previous_error:
                detail = "Last attempt · " + dep.previous_error
            fields.append(Text(detail, style="warn" if dep.issue else "muted"))
            table.add_row(*fields)
        return table

    return ByWidth(view)


def _display(snapshot: Inventory, *, issues: bool, libraries: bool, interactive: bool) -> None:
    subtitle = "Issues only" if issues else "All"
    header = Text.assemble(
        ("QYTrace", "accent"),
        ("  /  Dependencies    ", "bold"),
        (snapshot.platform, "muted"),
        ("    " + subtitle, "info"),
    )
    console.print(header)
    if snapshot.tools_dir != snapshot.root / "tools_bin":
        console.print(Text("Project  " + _short(str(snapshot.root)), style="muted"))
    console.print(Text("Tools  " + _short(str(snapshot.tools_dir)), style="muted"))
    panes = []
    offset = 0
    for title, rows, python_group in (
        ("External tools", snapshot.tools, False),
        ("System", snapshot.system, False),
        ("Python packages", snapshot.libraries, True),
    ):
        if not interactive or python_group == libraries:
            panes.append(Pane(_rows(rows, offset, issues), title=title, meta=_counts(rows), pad=0))
        offset += len(rows)
    footer = (
        "Local checks only"
        if libraries or not interactive
        else "Python packages  " + _counts(snapshot.libraries)
    )
    console.print(HudFrame(panes, footer=Text(footer, style="muted")))
    if interactive:
        controls = [
            ("#", "details"),
            ("r", "refresh"),
            ("f", "all" if issues else "issues"),
            ("p", "tools" if libraries else "Python"),
            ("a", "formats"),
            ("i", "inspect"),
        ]
        console.print(Flow([keycap(k, label, slot=2) for k, label in controls], separator="  "))


def _details(row: Dependency, *, registered: bool) -> None:
    lookup = ""
    if registered:
        lookup = (
            "Local program only. No archive is downloaded."
            if "/" not in row.source and row.source != "GitHub"
            else "Checks the project tools folder and install record."
        )
    table = Table.grid(padding=(0, 2))
    table.add_column(style="muted")
    table.add_column(overflow="fold")
    for label, value in (
        ("Source", row.source),
        ("State", row.state),
        ("Reason", row.reason),
        ("How checked", lookup),
        ("Version", row.version),
        ("Location", _short(row.location)),
        ("Used by", ", ".join(row.used_by)),
        ("Last failed attempt", row.previous_error),
    ):
        if value:
            table.add_row(label, Text(value))
    console.print(
        HudFrame(
            [Pane(table, title=Text(row.name))],
            footer=Text("Checked locally · no program executed", style="muted"),
        )
    )


def _formats() -> None:
    panes = []
    for enabled, label in ((True, "Archive extraction"), (False, "Identification only")):
        table = Table.grid(padding=(0, 3))
        table.add_column(style="tool")
        table.add_column(overflow="fold")
        for fmt in FORMATS:
            if (fmt.kind != "inspect") == enabled:
                table.add_row(fmt.name, "  ".join(fmt.endings))
        panes.append(Pane(table, title=label))
    console.print(
        HudFrame(panes, footer=Text("Images and system installers stay closed", style="muted"))
    )


def _inspect() -> None:
    raw = Prompt.ask("Local package path (Enter to cancel)", default="", show_default=False).strip()
    if not raw:
        return
    if len(raw) > 1 and raw[0] == raw[-1] and raw[0] in ("'", '"'):
        raw = raw[1:-1]
    try:
        # iTerm escapes spaces when a file is dragged from Finder. Parse data only.
        path = Path(raw).expanduser()
        if os.name == "posix" and "\\" in raw and not path.exists():
            parts = shlex.split(raw)
            if len(parts) == 1:
                path = Path(parts[0]).expanduser()
        state, label, reason = inspect_package(path)
    except (OSError, RuntimeError, ValueError):
        console.print(
            "[warn]Cannot read this file. Choose a regular local file without links.[/warn]"
        )
        return
    console.print(
        HudFrame(
            [
                Pane(
                    Group(Text(label, style="tool"), Text(reason)),
                    title="Package inspection",
                    meta=state,
                )
            ],
            footer=Text("Read only · no extraction", style="muted"),
        )
    )


def interactive_dependencies() -> None:
    """Refresh on entry and on demand. No shell commands are accepted here."""
    issues = libraries = False
    refresh = True
    notice = ""
    try:
        while True:
            if _is_interactive():
                _clear_screen()
            if refresh:
                snapshot = _load()
                refresh = False
            _display(snapshot, issues=issues, libraries=libraries, interactive=True)
            if notice:
                console.print(Text(notice, style="warn"))
                notice = ""
            key = (
                Prompt.ask("Dependencies · Enter to return", default="", show_default=False)
                .strip()
                .lower()
            )
            if key in {"", "q", "0", "back"}:
                return
            if key == "r":
                refresh = True
            elif key == "f":
                issues = not issues
            elif key == "p":
                libraries = not libraries
            elif key in {"a", "i"} or (
                key.isascii()
                and key.isdigit()
                and len(key) <= 5
                and 1 <= int(key) <= len(snapshot.all_items)
            ):
                if _is_interactive():
                    _clear_screen()
                if key == "a":
                    _formats()
                elif key == "i":
                    _inspect()
                else:
                    number = int(key)
                    _details(
                        snapshot.all_items[number - 1], registered=number <= len(snapshot.tools)
                    )
                Prompt.ask("Enter to return to dependencies", default="", show_default=False)
            else:
                notice = "Choose a row number or one of the displayed keys."
    except (KeyboardInterrupt, EOFError, typer.Abort):
        return
    except (OSError, QYTraceError) as exc:
        console.print(Text(f"Cannot read the dependency list. {exc}", style="err"))
        if _is_interactive():
            console.input("Press Enter to return ")


@app.command("deps")
def dependencies_cmd(
    issues: bool = typer.Option(False, "--issues", help="Show items that need attention."),
    json_out: bool = typer.Option(False, "--json", help="Print a report without local file paths."),
) -> None:
    """Check local tools, system programs and Python packages without running them."""
    try:
        snapshot = _load()
    except (QYTraceError, OSError) as exc:
        console.print(Text(f"Cannot read the dependency list. {exc}", style="err"))
        raise typer.Exit(2) from None
    if json_out:
        typer.echo(json.dumps(snapshot.public(issues=issues), ensure_ascii=True))
    else:
        _display(snapshot, issues=issues, libraries=False, interactive=False)
