"""Public entry points open the main menu without selecting an action."""

from __future__ import annotations

import os
import socket
import subprocess
from importlib.metadata import distribution
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qytrace.cli import app, launcher
from qytrace.manager import ToolManager

ROOT = Path(__file__).resolve().parents[2]


def test_console_entrypoint() -> None:
    commands = [
        e.name for e in distribution("qytrace").entry_points if e.group == "console_scripts"
    ]
    assert commands == ["qytrace"]
    assert app.info.name == "qytrace"


def test_menu_waits_for_input_without_installing(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("Startup must never install, scan, or start a review")

    monkeypatch.chdir(ROOT)
    monkeypatch.setattr(ToolManager, "install", forbidden)
    monkeypatch.setattr(launcher, "interactive_review", forbidden)
    monkeypatch.setattr(socket.socket, "connect", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    result = CliRunner().invoke(app, [], input="q\n")
    assert result.exit_code == 0, result.output
    assert "QYTrace" in result.output and "Local review" in result.output
    assert "Select tool or action" in result.output


@pytest.mark.skipif(os.name != "posix", reason="macOS and Linux launchers")
@pytest.mark.parametrize("executable", ["qytrace", "QYTrace.command"])
def test_launch_from_outside_the_checkout(tmp_path: Path, executable: str) -> None:
    if not (ROOT / ".venv/bin/qytrace").is_file():
        pytest.skip("Checkout launch requires its local virtual environment")
    launch = subprocess.run(
        [str(ROOT / executable)],
        cwd=tmp_path,
        input="q\n",
        encoding="utf-8",
        capture_output=True,
        timeout=20,
        env={**os.environ, "QYTRACE_ANIMATIONS": "false"},
    )
    assert launch.returncode == 0, launch.stderr
    assert "QYTrace" in launch.stdout and "Select tool or action" in launch.stdout
    assert "SYNTHETIC DEMO" not in launch.stdout
    assert not list(tmp_path.iterdir())
