"""The Nmap ``qytrace init`` asks the Linux distribution for, and sudo's permission to."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qytrace.cli import app
from qytrace.config import Settings
from qytrace.exceptions import QYTraceError, ToolNotFoundError
from qytrace.manager import ToolManager, load_registry
from qytrace.manager.linux_packages import PackageInstall, find_package
from qytrace.manager.platform_map import Mapping

_LINUX = Mapping("linux", "amd64")
_NMAP = "nmap:\n  source: local\n  binary: nmap\n"


class _Commands:
    """Stands in for ``subprocess.run``: remembers what ran, fails what it is told to."""

    def __init__(self, *failing: str, output: str = "") -> None:
        self.failing, self.output = failing, output
        self.ran: list[str] = []
        self.kwargs: dict[str, object] = {}

    def __call__(self, cmd: list[str], **kwargs: object) -> subprocess.CompletedProcess[str]:
        line = " ".join(cmd)
        self.ran.append(line)
        self.kwargs = kwargs
        failed = any(part in line for part in self.failing)
        return subprocess.CompletedProcess(cmd, int(failed), self.output, "")


def _have(monkeypatch: pytest.MonkeyPatch, *programs: str, root: bool = False) -> None:
    monkeypatch.setattr("qytrace.manager.linux_packages._is_root", lambda: root)
    monkeypatch.setattr(
        "qytrace.manager.linux_packages.find_in_path", lambda cmd: f"/bin/{cmd}" if cmd in programs else None
    )


@pytest.mark.parametrize(
    ("programs", "root", "shown"),
    [
        (("sudo", "apt-get"), False, "sudo apt-get install nmap"),
        (("sudo", "dnf", "yum"), False, "sudo dnf install nmap"),
        (("sudo", "pacman"), False, "sudo pacman -S nmap"),
        (("zypper",), True, "zypper install nmap"),
        (("apk",), True, "apk add nmap nmap-scripts"),
    ],
)
def test_the_systems_own_package_manager_is_used(
    monkeypatch: pytest.MonkeyPatch, programs: tuple[str, ...], root: bool, shown: str
) -> None:
    _have(monkeypatch, *programs, root=root)

    package = find_package("nmap", _LINUX)

    assert package is not None and package.shown == shown


def test_nothing_is_offered_that_cannot_work(monkeypatch: pytest.MonkeyPatch) -> None:
    _have(monkeypatch, "apt-get")
    assert find_package("nmap", _LINUX) is None, "neither root nor sudo"
    _have(monkeypatch, "sudo")
    assert find_package("nmap", _LINUX) is None, "no known package manager"
    _have(monkeypatch, "sudo", "apt-get")
    assert find_package("masscan", _LINUX) is None
    assert find_package("nmap", Mapping("darwin", "arm64")) is None


class TestInstall:
    def test_sudo_never_waits_for_a_password_here(self, monkeypatch: pytest.MonkeyPatch) -> None:
        commands = _Commands()
        monkeypatch.setattr(subprocess, "run", commands)
        monkeypatch.setenv("QYTRACE_GITHUB_TOKEN", "secret")

        PackageInstall("dnf", "/bin/dnf", "/bin/sudo").install()

        assert commands.ran == ["/bin/sudo -n /bin/dnf install -y nmap"]
        assert commands.kwargs["stdin"] == subprocess.DEVNULL
        env = commands.kwargs["env"]
        assert isinstance(env, dict) and "QYTRACE_GITHUB_TOKEN" not in env

    def test_an_old_package_list_is_refreshed_once(self, monkeypatch: pytest.MonkeyPatch) -> None:
        ran: list[str] = []

        def run(cmd: list[str], **_kwargs: object) -> subprocess.CompletedProcess[str]:
            ran.append(cmd[1])
            return subprocess.CompletedProcess(cmd, 0 if "update" in ran else 100, "", "E: Unable to locate package")

        monkeypatch.setattr(subprocess, "run", run)

        PackageInstall("apt-get", "/bin/apt-get", None).install()

        assert ran == ["install", "update", "install"]

    def test_a_failure_says_why(self, monkeypatch: pytest.MonkeyPatch) -> None:
        output = "Reading package lists...\nE: Could not get lock\nE: Unable to lock\n"
        monkeypatch.setattr(subprocess, "run", _Commands("install", output=output))

        with pytest.raises(QYTraceError, match="sudo apt-get install nmap.*Could not get lock"):
            PackageInstall("apt-get", "/bin/apt-get", "/bin/sudo").install()


class TestPermission:
    def test_root_and_a_sudo_without_a_password_are_not_asked(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(subprocess, "run", _Commands())
        assert PackageInstall("dnf", "/bin/dnf", None).authorized
        assert PackageInstall("dnf", "/bin/dnf", "/bin/sudo").authorized

    @pytest.mark.parametrize(("terminal", "ran"), [(True, ["/bin/sudo -v"]), (False, [])])
    def test_a_password_is_asked_only_on_a_terminal(
        self, monkeypatch: pytest.MonkeyPatch, terminal: bool, ran: list[str]
    ) -> None:
        commands = _Commands()
        monkeypatch.setattr(subprocess, "run", commands)
        monkeypatch.setattr("sys.stdin.isatty", lambda: terminal)

        assert PackageInstall("dnf", "/bin/dnf", "/bin/sudo").ask() is terminal
        assert commands.ran == ran


class TestCommands:
    """``init`` on a Linux without nmap, where apt has it."""

    @pytest.fixture
    def commands(self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Commands:
        commands = _Commands()
        nmap = str(tmp_path / "nmap")
        (tmp_path / "registry.yaml").write_text(_NMAP, encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("QYTRACE_ROOT_DIR", str(tmp_path))
        monkeypatch.setattr("qytrace.manager.get_target", lambda: _LINUX)
        monkeypatch.setattr(subprocess, "run", commands)
        monkeypatch.setattr(
            "qytrace.manager.find_package",
            lambda _binary, _mapping: PackageInstall("apt-get", "/bin/apt-get", "/bin/sudo"),
        )
        monkeypatch.setattr(
            "qytrace.manager.find_in_path",
            lambda _cmd: nmap if any("apt-get install" in line for line in commands.ran) else None,
        )
        return commands

    @pytest.mark.parametrize("command", [["init"], ["init", "nmap"], ["prepare"]])
    def test_nmap_is_installed(self, commands: _Commands, command: list[str]) -> None:
        result = CliRunner().invoke(app, command)

        assert result.exit_code == 0, result.stdout
        assert commands.ran[0] == "/bin/sudo -n true"
        assert commands.ran[1].startswith("/bin/sudo -n /bin/apt-get install -y")
        assert len(commands.ran) == 2

    @pytest.mark.parametrize(("command", "code"), [(["init"], 0), (["init", "nmap"], 1)])
    def test_without_permission_the_command_is_shown(
        self, commands: _Commands, command: list[str], code: int
    ) -> None:
        commands.failing = ("sudo -n true",)

        result = CliRunner().invoke(app, command)

        assert result.exit_code == code
        assert "needs administrator rights" in result.stdout
        assert "sudo apt-get install nmap" in result.stdout
        assert not any("install" in line for line in commands.ran)

    def test_the_manager_says_how_it_will_be_installed(self, tmp_path: Path, commands: _Commands) -> None:
        manager = ToolManager(Settings(root_dir=tmp_path), load_registry(tmp_path / "registry.yaml"), _LINUX)

        assert manager.fetchable("nmap") and manager.source("nmap") == "apt-get"
        with pytest.raises(ToolNotFoundError, match="qytrace init nmap.*sudo apt-get install nmap"):
            manager.binary_path("nmap")
        manager.install("nmap")
        assert manager.source("nmap") == "nmap.org" and manager.install("nmap", force=True).up_to_date
