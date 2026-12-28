"""Installs of ``source: local`` tools from the Linux distribution: Nmap.

Nmap publishes no portable Linux build, and every distribution packages it, so there
``qytrace init`` asks the system's own package manager. That needs root: a root shell
runs it directly, anyone else through ``sudo``, which asks for the password itself.
The distribution picks the version and verifies what it downloads; nothing is pinned
here or in ``tools.lock``.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass

from qytrace.exceptions import QYTraceError
from qytrace.logging import get_logger
from qytrace.manager.platform_map import Mapping
from qytrace.manager.verify import find_in_path

__all__ = ["PackageInstall", "find_package"]

LOG = get_logger("manager.linux_packages")

#: Program → what installs Nmap with it, in the order they are looked for. ``-sV``
#: needs Nmap's scripts, which only Alpine packages apart. A fresh machine often has
#: apt's own nightly update running: wait for its lock, do not fail on it.
_INSTALL: dict[str, tuple[str, ...]] = {
    "apt-get": ("install", "-y", "-o", "DPkg::Lock::Timeout=120", "nmap"),
    "dnf": ("install", "-y", "nmap"),
    "yum": ("install", "-y", "nmap"),
    "zypper": ("--non-interactive", "install", "nmap"),
    "pacman": ("-S", "--noconfirm", "--needed", "nmap"),
    "apk": ("add", "nmap", "nmap-scripts"),
}

#: Refreshes the package list where an install does not: a new system or a container
#: starts with none, and an old list names files the mirror no longer has.
_REFRESH: dict[str, tuple[str, ...]] = {
    "apt-get": ("update",),
    "apk": ("update",),
}


@dataclass(frozen=True)
class PackageInstall:
    """One package manager of this system, ready to install the tool."""

    program: str
    path: str
    #: ``sudo``'s path, or ``None`` when this process is root already.
    sudo: str | None

    @property
    def shown(self) -> str:
        """The command as the user would type it."""
        packages = [arg for arg in _INSTALL[self.program] if arg.startswith("nmap")]
        verb = {"pacman": "-S", "apk": "add"}.get(self.program, "install")
        return " ".join([*(["sudo"] if self.sudo else []), self.program, verb, *packages])

    @property
    def authorized(self) -> bool:
        """True when it can install right now: as root, or through a ``sudo`` that asks nothing."""
        return self.sudo is None or _quiet([self.sudo, "-n", "true"])

    def ask(self) -> bool:
        """Let ``sudo`` ask for the password on the terminal, before a live table draws over
        its question. False when it is refused, or there is no terminal to ask on."""
        if self.sudo is None or not sys.stdin.isatty():
            return False
        try:
            return subprocess.run([self.sudo, "-v"], check=False).returncode == 0
        except OSError as exc:
            LOG.debug("sudo cannot run: %s", exc)
            return False

    def install(self) -> None:
        """Install the package; raise :class:`QYTraceError` with the manager's own reason."""
        done = self._run(_INSTALL[self.program])
        if done.returncode != 0 and self.program in _REFRESH:
            self._run(_REFRESH[self.program])
            done = self._run(_INSTALL[self.program])
        if done.returncode != 0:
            raise QYTraceError(f"`{self.shown}` failed: {_reason(done)}")

    def _run(self, args: tuple[str, ...]) -> subprocess.CompletedProcess[str]:
        from qytrace.pipeline.executor import tool_environment  # that package imports this one

        command = [*([self.sudo, "-n"] if self.sudo else []), self.path, *args]
        LOG.debug("running %s", " ".join(command))
        try:
            return subprocess.run(
                command,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                env=tool_environment(),
                check=False,
            )
        except OSError as exc:
            raise QYTraceError(f"could not run {self.program}: {exc}") from exc


def find_package(binary: str, mapping: Mapping) -> PackageInstall | None:
    """How this Linux installs ``binary``, or ``None``: another system or tool, no known
    package manager, or neither root nor ``sudo``."""
    if binary != "nmap" or mapping.os_name != "linux":
        return None
    sudo = None if _is_root() else find_in_path("sudo")
    if sudo is None and not _is_root():
        return None
    for program in _INSTALL:
        path = find_in_path(program)
        if path is not None:
            return PackageInstall(program, path, sudo)
    return None


def _is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def _quiet(command: list[str]) -> bool:
    try:
        return subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, check=False).returncode == 0
    except OSError:
        return False


def _reason(done: subprocess.CompletedProcess[str]) -> str:
    """The line that says why: the first ``E:``/``error:`` line, else the last one printed."""
    lines = [line.strip() for line in f"{done.stdout}\n{done.stderr}".splitlines() if line.strip()]
    errors = [line for line in lines if line.lower().startswith(("e:", "error:", "sudo:"))]
    return (errors or lines[-1:] or [f"exit code {done.returncode}"])[0]
