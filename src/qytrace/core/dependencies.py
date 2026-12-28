"""Local dependency inventory. Check presence and recorded state without executing programs."""

from __future__ import annotations

import os
import platform
import re
import shutil
import sys
from collections import defaultdict
from dataclasses import dataclass
from importlib import metadata
from pathlib import Path

from qytrace.core.workspace import binary_on_disk
from qytrace.exceptions import QYTraceError
from qytrace.manager import ToolManager, find_in_path
from qytrace.manager.diagnostics import last_failure
from qytrace.tools.gowitness import _find_chrome


@dataclass(frozen=True)
class Dependency:
    name: str
    source: str
    state: str
    reason: str
    version: str = ""
    location: str = ""
    used_by: tuple[str, ...] = ()
    previous_error: str = ""

    @property
    def issue(self) -> bool:
        return self.state != "ready" or bool(self.previous_error)

    def public(self) -> dict[str, object]:
        """Deliberately omit local paths and any registry configuration."""
        return {
            "name": self.name,
            "source": self.source,
            "state": self.state,
            "reason": self.reason,
            "version": self.version,
            "used_by": list(self.used_by),
            "previous_error": self.previous_error,
        }


@dataclass(frozen=True)
class Inventory:
    root: Path
    tools_dir: Path
    platform: str
    tools: tuple[Dependency, ...]
    system: tuple[Dependency, ...]
    libraries: tuple[Dependency, ...]

    @property
    def all_items(self) -> tuple[Dependency, ...]:
        return self.tools + self.system + self.libraries

    def public(self, *, issues: bool = False) -> dict[str, object]:
        groups = {"tools": self.tools, "system": self.system, "libraries": self.libraries}
        return {
            "schema": "qytrace.dependencies/1",
            "platform": self.platform,
            **{
                key: [row.public() for row in rows if not issues or row.issue]
                for key, rows in groups.items()
            },
        }


def _registered(manager: ToolManager, name: str, used_by: tuple[str, ...]) -> Dependency:
    spec = manager.spec(name)
    root = manager.settings.tools_dir
    source = "local" if spec.is_local else "GitHub"
    problem = "" if spec.is_local else last_failure(manager.settings.cache_dir, name)
    state, reason, location = "missing", "Absent from this workspace", ""
    if spec.is_local:
        reason = "Configured file absent" if spec.path else "Not on PATH"
    try:
        path = manager.binary_path(name)
        location = str(path)
        if not path.is_file() or not os.access(path, os.X_OK):
            state, reason = "blocked", "File cannot be executed"
        else:
            state = "ready"
            reason = (
                ("Configured file" if spec.path else "Found on PATH")
                if spec.is_local
                else "Workspace copy"
            )
    except QYTraceError:
        if not spec.is_local:
            try:
                if binary_on_disk(root, name, spec.binary):
                    state, reason = "blocked", "Present but not executable"
            except OSError:
                state, reason = "blocked", "Folder cannot be read"
    except (OSError, ValueError, RuntimeError):
        state, reason = "blocked", "File cannot be read"

    version = ""
    if spec.is_local:
        version = manager.installed_version(name) or ""
        source = "Homebrew" if version else source
    else:
        receipt = manager.install_state(name)
        if receipt is None:
            if (root / f".{name}.install.json").exists():
                reason = "Invalid install record"
                if state == "ready":
                    state = "review"
            elif state == "ready":
                reason = "Found without install record"
        elif state == "missing":
            reason = "Install recorded, file absent"
        elif state == "ready":
            if (
                receipt.get("os", manager.mapping.os_name) != manager.mapping.os_name
                or receipt.get("arch", manager.mapping.arch) != manager.mapping.arch
            ):
                state, reason = "review", "Record for another platform"
            elif receipt.get("binary") and receipt["binary"] != str(Path(location).resolve()):
                state, reason = "review", "Record points elsewhere"
            elif isinstance(receipt.get("version"), str):
                version = receipt["version"]
    return Dependency(name, source, state, reason, version, location, used_by, problem)


def _system(
    name: str,
    path: str | None,
    used_by: tuple[str, ...],
    *,
    source: str = "local",
    version: str = "",
    previous_error: str = "",
) -> Dependency:
    state, reason = "missing", "Not detected"
    if path:
        if os.path.isfile(path) and os.access(path, os.X_OK):
            state, reason = "ready", "Detected"
        else:
            state, reason = "blocked", "File cannot be executed"
    return Dependency(name, source, state, reason, version, path or "", used_by, previous_error)


def _libraries() -> tuple[Dependency, ...]:
    """Report installed versions of direct runtime requirements without importing them."""
    try:
        requirements = metadata.requires("qytrace") or []
    except metadata.PackageNotFoundError:
        return (Dependency("qytrace", "Python", "review", "Distribution metadata unavailable"),)
    results = []
    for requirement in requirements:
        # QYTrace's current runtime dependencies are unconditional. Dev extras are optional.
        match = re.match(r"^([a-zA-Z0-9_.-]+)", requirement)
        if not match or ";" in requirement:
            continue
        name = match.group(1)
        try:
            version = metadata.version(name)
        except metadata.PackageNotFoundError:
            version = ""
        results.append(
            Dependency(
                name,
                "Python",
                "ready" if version else "missing",
                requirement if version else "Package metadata absent",
                version,
            )
        )
    return tuple(results)


def _relationships(manager: ToolManager) -> dict[str, tuple[str, ...]]:
    uses: dict[str, set[str]] = defaultdict(set)
    for name in manager.registry.names():
        for dep in manager.spec(name).check_deps:
            uses[dep].add(name)
    return {dep: tuple(sorted(names)) for dep, names in uses.items()}


def _uv_location() -> str | None:
    # A Finder launch can have a shorter PATH than the terminal. Match start.sh.
    if os.name == "posix":
        for folder in (".local", ".cargo"):
            candidate = Path.home() / folder / "bin" / "uv"
            if candidate.is_file() and os.access(candidate, os.X_OK):
                return str(candidate)
    return shutil.which("uv")


def system_dependencies(manager: ToolManager) -> tuple[Dependency, ...]:
    """Cheap startup checks. Registered programs are already checked by the launcher."""
    names = manager.registry.names()
    used_by = _relationships(manager)
    system = [
        _system("Python", sys.executable, ("QYTrace",), version=platform.python_version()),
        _system("uv", _uv_location(), ("Environment setup",)),
    ]
    for dep in sorted(used_by.keys() - set(names)):
        system.append(_system(dep, find_in_path(dep), used_by[dep]))
    if "gowitness" in names:
        try:
            chrome = _find_chrome(manager.settings.tools_dir)
        except (OSError, QYTraceError):
            system.append(Dependency("Chromium", "local", "blocked", "Browser check failed"))
        else:
            managed = chrome and Path(chrome).is_relative_to(manager.settings.tools_dir)
            system.append(
                _system(
                    "Chromium",
                    chrome,
                    ("gowitness",),
                    source="managed" if managed else "local",
                    previous_error=last_failure(manager.settings.cache_dir, "chromium"),
                )
            )
    return tuple(system)


def inventory(manager: ToolManager) -> Inventory:
    used_by = _relationships(manager)
    tools = tuple(
        _registered(manager, name, used_by.get(name, ())) for name in manager.registry.names()
    )
    return Inventory(
        manager.settings.root_dir,
        manager.settings.tools_dir,
        manager.mapping.label,
        tools,
        system_dependencies(manager),
        _libraries(),
    )
