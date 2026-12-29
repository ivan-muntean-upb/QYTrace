"""Nmap on Windows: unpacked from its official installer, which is never run (offline)."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qytrace.cli import app
from qytrace.config import Settings
from qytrace.exceptions import ChecksumError, QYTraceError, ToolNotFoundError
from qytrace.manager import ToolManager, load_registry, nmap_windows
from qytrace.manager.nmap_windows import VERSION
from qytrace.manager.platform_map import Mapping

_WINDOWS = Mapping("windows", "amd64")
#: The real one: conftest replaces it for every test.
_OFFERED = nmap_windows.WindowsNmap.offered
_PINS = ("_7ZR", "_7Z", "_SETUP")


class _Downloads:
    """Stands in for the HTTP client; the files hold their own URL."""

    def __init__(self) -> None:
        self.urls: list[str] = []

    def download(self, url: str, path: Path, *, expected_size: int | None = None) -> None:
        self.urls.append(url)
        path.write_text(url, encoding="utf-8")

    def close(self) -> None:
        pass


class _Programs:
    """Stands in for 7-Zip and Nmap: unpacks what each real package holds."""

    def __init__(self) -> None:
        self.ran: list[list[str]] = []
        self.broken = ""
        self.runtime = True

    def __call__(self, command: list[str], what: str) -> None:
        self.ran.append(command)
        if self.broken and self.broken in what:
            raise QYTraceError(f"could not {what} (exit code 2)")
        if command[1] == "--version":
            return
        out = Path(next(arg for arg in command if arg.startswith("-o"))[2:])
        archive = Path(next(arg for arg in command[2:] if not arg.startswith("-")))
        files = {
            "7z2606.exe": {"7z.exe": b"", "7z.dll": b""},
            f"nmap-{VERSION}-setup.exe": {
                "nmap.exe": VERSION.encode(), "scripts/a.nse": b"", "$PLUGINSDIR/vc_redist.x86.exe": b"",
            },
            "vc_redist.x86.exe": {"1": b"", "2.cab": b"", "4.cab": b""},
            "2.cab": {"u0": b"text"},
            "4.cab": {"a8": b"\xd0\xcf\x11\xe0", "a10": b"MSCF", "a11": b"MSCF"},
        }.get(archive.name, {})
        if archive.name == "a10" and self.runtime:
            files = {command[-1]: b"runtime"}
        for name, body in files.items():
            (out / name).parent.mkdir(parents=True, exist_ok=True)
            (out / name).write_bytes(body)


@pytest.fixture
def programs(monkeypatch: pytest.MonkeyPatch) -> _Programs:
    fake = _Programs()
    monkeypatch.setattr(nmap_windows, "_run", fake)
    for name in _PINS:
        pin = getattr(nmap_windows, name)
        monkeypatch.setattr(nmap_windows, name, replace(pin, sha256=hashlib.sha256(pin.url.encode()).hexdigest()))
    monkeypatch.setattr("qytrace.manager.WindowsNmap.offered", staticmethod(_OFFERED))
    return fake


@pytest.fixture
def manager(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, programs: _Programs) -> ToolManager:
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    registry = tmp_path / "registry.yaml"
    registry.write_text("nmap:\n  source: local\n  binary: nmap\n", encoding="utf-8")
    settings = Settings(root_dir=tmp_path, tools_dir=tmp_path / "tools_bin")
    manager = ToolManager(settings, load_registry(registry), _WINDOWS)
    manager._client = _Downloads()  # type: ignore[assignment]
    return manager


def _urls(manager: ToolManager) -> list[str]:
    return manager._client.urls  # type: ignore[union-attr]


def test_init_unpacks_nmap_and_its_runtime_into_the_tools_directory(manager: ToolManager) -> None:
    assert manager.fetchable("nmap") and not manager.is_installed("nmap")
    assert manager.source("nmap") == "nmap.org"
    with pytest.raises(ToolNotFoundError, match="qytrace init nmap"):
        manager.binary_path("nmap")

    result = manager.install("nmap")

    folder = manager.settings.tools_dir / "nmap"
    assert result.binary == folder / "nmap.exe" and result.version == VERSION
    assert sorted(path.name for path in folder.iterdir()) == ["msvcp140.dll", "nmap.exe", "scripts", "vcruntime140.dll"]
    assert manager.is_installed("nmap") and manager.installed_version("nmap") == VERSION
    assert manager.dependency("nmap") == str(folder / "nmap.exe")
    leftovers = {path.name for path in manager.settings.tools_dir.iterdir()} - {"nmap", ".nmap.install.json"}
    assert leftovers == set(), "7-Zip and the installer are not kept"


def test_the_installer_itself_is_never_run(manager: ToolManager, programs: _Programs) -> None:
    manager.install("nmap")
    assert {Path(command[0]).name for command in programs.ran} == {"7zr.exe", "7z.exe", "nmap.exe"}


def test_a_second_init_downloads_nothing_unless_forced_or_outdated(manager: ToolManager) -> None:
    manager.install("nmap")
    downloads = len(_urls(manager))

    assert manager.install("nmap").up_to_date
    assert len(_urls(manager)) == downloads

    assert not manager.install("nmap", force=True).up_to_date
    state = manager.settings.tools_dir / ".nmap.install.json"
    state.write_text(state.read_text(encoding="utf-8").replace(VERSION, "7.80"), encoding="utf-8")
    assert not manager.install("nmap").up_to_date
    assert len(_urls(manager)) == 3 * downloads


def test_a_copy_on_path_is_used_and_left_alone(manager: ToolManager, monkeypatch: pytest.MonkeyPatch) -> None:
    theirs = manager.settings.root_dir / "theirs" / "nmap.exe"
    monkeypatch.setattr("qytrace.manager.find_in_path", lambda cmd: str(theirs) if cmd == "nmap" else None)

    assert not manager.fetchable("nmap")
    assert manager.install("nmap", force=True).binary == theirs
    assert manager.source("nmap") == "nmap.org" and _urls(manager) == []


def test_a_changed_download_is_refused(manager: ToolManager, monkeypatch: pytest.MonkeyPatch, programs: _Programs) -> None:
    monkeypatch.setattr(nmap_windows, "_SETUP", replace(nmap_windows._SETUP, sha256="0" * 64))

    with pytest.raises(ChecksumError, match="SHA-256 mismatch"):
        manager.install("nmap")

    assert programs.ran == [] and not manager.is_installed("nmap")
    assert list(manager.settings.tools_dir.iterdir()) == []


@pytest.mark.parametrize("broken", ["unpack nmap", "start the unpacked nmap"])
def test_a_failed_update_keeps_the_working_copy(manager: ToolManager, programs: _Programs, broken: str) -> None:
    manager.install("nmap")
    programs.broken = broken

    with pytest.raises(QYTraceError, match=broken):
        manager.install("nmap", force=True)

    assert manager.is_installed("nmap")
    assert {path.name for path in manager.settings.tools_dir.iterdir()} == {"nmap", ".nmap.install.json"}


def test_a_package_without_the_runtime_is_an_error(manager: ToolManager, programs: _Programs) -> None:
    programs.runtime = False
    with pytest.raises(QYTraceError, match=r"no msvcp140\.dll"):
        manager.install("nmap")


def test_other_tools_and_systems_are_not_affected(manager: ToolManager) -> None:
    assert not nmap_windows.WindowsNmap.offered("masscan", _WINDOWS)
    elsewhere = ToolManager(manager.settings, manager.registry, Mapping("darwin", "arm64"))
    assert not elsewhere.fetchable("nmap") and elsewhere.dependency("nmap") is None


def test_init_and_status_show_it(tmp_path: Path, manager: ToolManager, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QYTRACE_ROOT_DIR", str(tmp_path))
    monkeypatch.setattr("qytrace.manager.get_target", lambda: _WINDOWS)
    monkeypatch.setattr("qytrace.manager.GitHubClient", lambda **_: _Downloads())

    done = CliRunner().invoke(app, ["init", "nmap"])
    assert done.exit_code == 0, done.output
    assert VERSION in done.output and "installed" in done.output

    status = CliRunner().invoke(app, ["status"])
    assert status.exit_code == 0 and "nmap.org" in status.output and "ready" in status.output


def test_a_program_that_fails_says_what_it_was_doing(tmp_path: Path) -> None:
    with pytest.raises(QYTraceError, match="could not unpack x"):
        nmap_windows._run([str(tmp_path / "missing.exe")], "unpack x")
