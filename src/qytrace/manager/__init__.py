"""Dependency-management subsystem (ToolManager): install and verify tools.

Public surface is the :class:`ToolManager`, which ties together the GitHub
client, OS/Arch mapping, installer and ``tools.lock`` to fetch precompiled
binaries from GitHub Releases — exactly the releases the lock pins, each archive
verified against its locked SHA-256.
"""

from __future__ import annotations

import json
import os
import sys
import tempfile
import uuid
from importlib import metadata
from pathlib import Path
from typing import TYPE_CHECKING

from qytrace.config import Settings
from qytrace.exceptions import (
    DownloadError,
    LockError,
    QYTraceError,
    RegistryError,
    ToolNotFoundError,
)
from qytrace.manager.chromium import ChromiumInstallResult
from qytrace.manager.github_client import GitHubClient
from qytrace.manager.homebrew import brew_formula, brew_install, brew_version, find_brew
from qytrace.manager.installer import InstallResult, ToolInstaller
from qytrace.manager.linux_packages import PackageInstall, find_package
from qytrace.manager.lock import (
    LOCK_NAME,
    ChangeKind,
    LockChange,
    LockedTool,
    LockUpdate,
    ToolLock,
    read_lock,
    replaced_files,
    reselected_platforms,
    resolve_tool,
    stale_reason,
    write_lock,
)
from qytrace.manager.nmap_windows import VERSION as WINDOWS_NMAP
from qytrace.manager.nmap_windows import WindowsNmap
from qytrace.manager.package_db import package_version
from qytrace.manager.platform_map import Mapping, asset_patterns, get_target
from qytrace.manager.registry import ToolRegistry, ToolSpec, load_registry
from qytrace.manager.verify import ensure_binary, find_beside_python, find_in_path

if TYPE_CHECKING:  # qytrace.plugin and the tools import this package's registry module
    from qytrace.manager.plugins import PluginSet
    from qytrace.plugin import BaseTool, ToolPlugin

__all__ = [
    "ToolManager",
    "InstallResult",
    "ChromiumInstallResult",
    "ToolInstaller",
    "GitHubClient",
    "ToolRegistry",
    "ToolSpec",
    "Mapping",
    "load_registry",
    "ensure_binary",
    "find_in_path",
    "get_target",
    "asset_patterns",
]


class ToolManager:
    """Facade over install/verify for the CLI and pipeline engine."""

    def __init__(
        self,
        settings: Settings,
        registry: ToolRegistry,
        mapping: Mapping | None = None,
        *,
        lock_path: Path | None = None,
        plugins: PluginSet | None = None,
    ) -> None:
        self.settings = settings
        self.registry = registry
        #: The plugin tools in use and every declared one's state; ``None`` without plugins.
        self.plugins = plugins
        self.mapping = mapping or get_target()
        #: The ``tools.lock`` installs come from: next to the registry in use (the
        #: CLI passes that); ``<root_dir>/tools.lock`` when not given.
        self.lock_path = lock_path if lock_path is not None else settings.root_dir / LOCK_NAME
        #: Tools this manager added to the lock while installing, in order — so
        #: ``init`` and the launcher can say what they pinned.
        self.added_to_lock: list[str] = []
        self._client: GitHubClient | None = None

    @property
    def client(self) -> GitHubClient:
        if self._client is None:
            self._client = GitHubClient(
                token=self.settings.github_token,
                cache_dir=self.settings.cache_dir if self.settings.github_rate_fallback else None,
                timeout=self.settings.request_timeout,
            )
        return self._client

    def close(self) -> None:
        if self._client is not None:
            self._client.close()
            self._client = None

    def spec(self, name: str) -> ToolSpec:
        if name not in self.registry:
            reason = self.unavailable(name)
            if reason is not None:
                raise RegistryError(reason)
        return self.registry.require(name)

    # -- the tools in use ---------------------------------------------------------
    @property
    def tools(self) -> dict[str, ToolPlugin]:
        """Every usable tool's description, by name: the built-in ones and the plugins' in use."""
        from qytrace.tools import BUILTIN  # the tools import this package's registry module

        return {**BUILTIN, **(self.plugins.tools if self.plugins is not None else {})}

    def unavailable(self, name: str) -> str | None:
        """Why a plugin tool cannot be used, as a sentence; ``None`` for any other name."""
        return self.plugins.unavailable(name) if self.plugins is not None else None

    def adapter_class(self, name: str) -> type[BaseTool]:
        """``name``'s adapter class — for what it knows before a binary exists (prompts,
        target validation). :class:`RegistryError` when no usable tool has the name."""
        tool = self.tools.get(name)
        if tool is None:
            raise RegistryError(self.unavailable(name) or f"no adapter registered for tool {name!r}")
        return tool.adapter

    def adapter_for(self, name: str, binary: Path) -> BaseTool:
        """``name``'s adapter on its recipe and installed ``binary``, reading its lines
        with the record model its description names and redacting secrets as the
        settings say."""
        adapter = self.adapter_class(name)(self.spec(name), binary)
        adapter._record = self.tools[name].record
        adapter.redact_secrets = self.settings.redact_secrets
        return adapter

    # -- tools.lock -----------------------------------------------------------
    def load_lock(self) -> ToolLock:
        """The lock on disk, or an empty one when there is no file yet."""
        return read_lock(self.lock_path) or ToolLock()

    def _resolve(self, spec: ToolSpec) -> LockedTool:
        # A file Windows Defender is still scanning must not fail the cleanup.
        with tempfile.TemporaryDirectory(prefix="qytrace-lock-", ignore_cleanup_errors=True) as work:
            return resolve_tool(self.client, spec, work_dir=Path(work))

    def locked(self, name: str) -> LockedTool:
        """``name``'s entry in ``tools.lock``, adding it (and writing the lock) when
        the tool is not locked yet. An entry the registry no longer matches is a
        :class:`LockError`: installing never rewrites a pin — ``qytrace lock`` does."""
        spec = self.spec(name)
        lock = self.load_lock()
        entry = lock.tools.get(name)
        if entry is None:
            entry = self._resolve(spec)
            write_lock(self.lock_path, ToolLock(tools={**lock.tools, name: entry}))
            self.added_to_lock.append(name)
        reason = stale_reason(spec, entry)
        if reason is not None:
            raise LockError(f"{LOCK_NAME} is out of date for {name}: {reason} — run `qytrace lock`")
        return entry

    def update_lock(self, names: list[str] | None = None, *, upgrade: bool = False) -> LockUpdate:
        """Bring ``tools.lock`` in line with the registry; write it if anything changed.

        Tools missing from the lock are added and stale entries (a changed
        ``repo`` / ``version:``) re-resolved; without ``names``, entries for tools
        gone from the registry (or now ``local``) are dropped. ``upgrade`` also
        re-resolves the entries that still match, moving them to the newest
        release the registry allows — but a release whose already-locked files
        changed under the same tag is refused and its entry kept. ``names``
        limits which tools are considered; an unknown one is a RegistryError.
        """
        lock = self.load_lock()
        tools = dict(lock.tools)
        downloadable = [name for name in self.registry.names() if not self.spec(name).is_local]
        changes: list[LockChange] = []
        if names is None:
            # A disabled plugin's tool is not gone: its pin stays for when it is enabled again.
            declared = self.plugins.declared() if self.plugins is not None else frozenset()
            for gone in sorted(set(tools) - set(downloadable) - declared):
                changes.append(LockChange(gone, tools.pop(gone).tag, None, "removed"))
        for name in downloadable if names is None else names:
            spec = self.spec(name)
            if spec.is_local:
                continue
            entry = tools.get(name)
            before = entry.tag if entry is not None else None
            stale = entry is not None and stale_reason(spec, entry) is not None
            if entry is not None and not stale and not upgrade:
                changes.append(LockChange(name, before, before, "unchanged", entry.sources))
                continue
            try:
                fresh = self._resolve(spec)
            except QYTraceError as exc:
                changes.append(LockChange(name, before, None, "failed", error=str(exc)))
                continue
            if entry is not None and entry.repo.lower() == fresh.repo.lower() and entry.tag == fresh.tag:
                # The same release as locked: a file it already published must not
                # change — and unless our own selection changed (a stale entry),
                # neither may which file a platform gets.
                suspicious = replaced_files(entry, fresh) or ([] if stale else reselected_platforms(entry, fresh))
                if suspicious:
                    error = (
                        f"{entry.tag} changed upstream after it was locked ({', '.join(suspicious)}); "
                        f"kept the locked files — to accept the new ones, remove {name} from "
                        f"{LOCK_NAME} and run `qytrace lock {name}`"
                    )
                    changes.append(LockChange(name, before, before, "failed", error=error))
                    continue
            change: ChangeKind
            if entry is None:
                change = "added"
            elif stale:
                change = "re-resolved"
            elif fresh.tag != entry.tag:
                change = "upgraded"
            else:
                change = "unchanged" if fresh == entry else "updated"
            tools[name] = fresh
            changes.append(LockChange(name, before, fresh.tag, change, fresh.sources))
        updated = ToolLock(tools=tools)
        written, error = updated != lock, ""
        if written:
            try:
                write_lock(self.lock_path, updated)
            except LockError as exc:
                # Keep the computed changes: the caller still shows what would
                # have been pinned, then why it could not be saved.
                written, error = False, str(exc)
        return LockUpdate(changes=changes, written=written, path=self.lock_path, error=error)

    def binary_path(self, name: str) -> Path:
        """Return the binary path for ``name`` or raise ``ToolNotFoundError``.

        A ``source: local`` tool is resolved from its configured ``path`` or
        from PATH (it is never downloaded); a github tool from ``tools_dir``.
        A relative configured ``path`` is resolved against ``settings.root_dir``.
        """
        spec = self.spec(name)
        if spec.is_local:
            if spec.path:
                candidate = Path(spec.path)
                if not candidate.is_absolute():
                    candidate = (self.settings.root_dir / candidate).resolve()
                if candidate.is_file():
                    return candidate
                raise ToolNotFoundError(f"{name}: configured path does not exist: {candidate}")
            found = find_beside_python(spec.binary or name) or find_in_path(spec.binary or name)
            if found:
                return Path(found)
            if self._own_nmap(name):
                own = WindowsNmap.executable(self.settings.tools_dir)
                if own is None:
                    raise ToolNotFoundError(f"{name} is not installed — run `qytrace init {name}`")
                return own
            if self._homebrew(name) is not None:
                raise ToolNotFoundError(
                    f"{name} is not installed — run `qytrace init {name}` to install it with Homebrew"
                )
            package = self.system_package(name)
            if package is not None:
                raise ToolNotFoundError(
                    f"{name} is not installed — run `qytrace init {name}`, which runs `{package.shown}`"
                )
            raise ToolNotFoundError(
                f"{name} is not installed — install it with your system's package manager"
            )
        return ensure_binary(self.settings.tools_dir, name, spec.binary)

    def _homebrew(self, name: str) -> tuple[str, str] | None:
        """``brew`` and the formula it installs a ``source: local`` tool from. ``None`` off
        macOS, without Homebrew, for a tool with its own ``path``, and for any other tool."""
        spec = self.registry.get(name)
        if spec is None or not spec.is_local or spec.path:
            return None
        formula = brew_formula(spec.binary or name, self.mapping)
        brew = find_brew() if formula is not None else None
        return (brew, formula) if brew is not None and formula is not None else None

    def _own_nmap(self, name: str) -> bool:
        """True for Nmap on Windows, which QYTrace unpacks into ``tools_dir`` itself."""
        spec = self.registry.get(name)
        if spec is None or not spec.is_local or spec.path:
            return False
        return WindowsNmap.offered(spec.binary or name, self.mapping)

    def dependency(self, program: str) -> str | None:
        """The path of a ``check_deps`` program: on PATH, or the copy QYTrace installed."""
        found = find_in_path(program)
        if found is None and self._own_nmap(program):
            own = WindowsNmap.executable(self.settings.tools_dir)
            return None if own is None else str(own)
        return found

    def system_package(self, name: str) -> PackageInstall | None:
        """The Linux package manager that installs a ``source: local`` tool here. ``None`` on
        another system, for a tool with its own ``path``, and for any other tool."""
        spec = self.registry.get(name)
        if spec is None or not spec.is_local or spec.path:
            return None
        return find_package(spec.binary or name, self.mapping)

    def source(self, name: str) -> str:
        """Where ``name`` comes from: its repository, the package manager that installs or
        installed it, ``nmap.org`` for any other Nmap, or ``local`` for a program of the user's."""
        spec = self.spec(name)
        if not spec.is_local:
            return spec.repo
        own = "nmap.org" if (spec.binary or name) == "nmap" else "local"
        if self.fetchable(name):
            if self._own_nmap(name):
                return "nmap.org"
            package = self.system_package(name)
            return "Homebrew" if package is None else package.program
        try:
            binary = self.binary_path(name)
            if _with_python(binary):
                return "Python"
            return "Homebrew" if brew_version(binary) else own
        except (QYTraceError, OSError):
            return own

    def fetchable(self, name: str) -> bool:
        """True when QYTrace installs ``name`` itself: a github tool, Nmap on Windows, or a
        local one that Homebrew or the Linux distribution has, with no copy on PATH (that
        copy would be the one used)."""
        spec = self.registry.get(name)
        if spec is None:
            return False
        if not spec.is_local:
            return True
        if self._homebrew(name) is None and self.system_package(name) is None and not self._own_nmap(name):
            return False
        return find_in_path(spec.binary or name) is None

    def install_state(self, name: str) -> dict[str, str] | None:
        """Return the recorded install metadata (binary/version/os/arch) or ``None``."""
        state_path = self.settings.tools_dir / f".{name}.install.json"
        if not state_path.is_file():
            return None
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        return state if isinstance(state, dict) else None

    def installed_version(self, name: str) -> str | None:
        """The version of the copy in use: the one recorded when QYTrace installed it, or
        for a local tool the one its package manager did (Homebrew, the Linux distribution's
        or Python's). ``None`` when unknown."""
        spec = self.registry.get(name)
        if spec is not None and spec.is_local and not self.fetchable(name):
            try:
                binary = self.binary_path(name)
                if _with_python(binary):
                    return _python_version(name)
                version = brew_version(binary)
                return package_version(binary) if version is None and self.mapping.os_name == "linux" else version
            except (QYTraceError, OSError):
                return None
        return (self.install_state(name) or {}).get("version")

    def is_installed(self, name: str) -> bool:
        """Return true when the tool is available to run.

        A ``source: local`` tool counts as installed when its binary resolves
        (there is no install record for something we did not download); a github
        tool only after a successful install matching this OS/arch."""
        if self.spec(name).is_local:
            try:
                self.binary_path(name)
            except (QYTraceError, OSError):
                return False
            return True
        state = self.install_state(name)
        if state is None:
            return False
        try:
            binary = self.binary_path(name)
        except (QYTraceError, OSError, ValueError, TypeError):
            return False
        return (
            state.get("binary") == str(binary.resolve())
            and state.get("os") == self.mapping.os_name
            and state.get("arch") == self.mapping.arch
        )

    def install(self, name: str, *, force: bool = False) -> InstallResult:
        """Install one tool exactly as ``tools.lock`` pins it.

        A tool missing from the lock is added to it first. Nothing is downloaded —
        and no network is touched — when the locked version is already installed
        from the locked archive (the install state records both). A pre-lock
        install has no recorded hash, so it is re-downloaded once and verified.
        ``force`` re-downloads (and re-verifies) regardless. A local tool that Homebrew
        or the Linux distribution installs is not pinned, and never reinstalled.
        """
        spec = self.registry.require(name)
        if self._own_nmap(name):
            return self._install_nmap(spec, force=force)
        if spec.is_local:
            package = self.system_package(name)
            return self._install_with_homebrew(spec) if package is None else self._install_package(spec, package)
        entry = self.locked(name)
        asset = entry.assets.get(self.mapping.label)
        if asset is None:
            raise DownloadError(f"{name} {entry.tag} has no locked asset for {self.mapping.label}")
        state = None if force else self.install_state(name)
        if (
            state is not None
            and state.get("version") == entry.version
            and state.get("sha256") == asset.sha256
            and self.is_installed(name)
        ):
            return InstallResult(spec, self.binary_path(name), entry.version, up_to_date=True)

        state_path = self.settings.tools_dir / f".{name}.install.json"
        installer = ToolInstaller(
            self.client,
            self.settings.tools_dir,
            self.mapping,
            max_archive_size=self.settings.max_archive_size,
        )
        result = installer.install_locked(spec, entry.version, asset)
        _write_state(
            state_path,
            {
                "binary": str(result.binary.resolve()),
                "version": result.version,
                "sha256": asset.sha256,
                "os": self.mapping.os_name,
                "arch": self.mapping.arch,
            },
        )
        return result

    def _install_nmap(self, spec: ToolSpec, *, force: bool) -> InstallResult:
        """Nmap on Windows: a copy on PATH is left alone, else the pinned release is unpacked."""
        if self.is_installed(spec.name) and (
            not self.fetchable(spec.name) or (self.installed_version(spec.name) == WINDOWS_NMAP and not force)
        ):
            version = self.installed_version(spec.name) or "—"
            return InstallResult(spec, self.binary_path(spec.name), version, up_to_date=True)
        binary = WindowsNmap(self.client, self.settings.tools_dir).install()
        _write_state(
            self.settings.tools_dir / f".{spec.name}.install.json",
            {
                "binary": str(binary.resolve()),
                "version": WINDOWS_NMAP,
                "os": self.mapping.os_name,
                "arch": self.mapping.arch,
            },
        )
        return InstallResult(spec, binary, WINDOWS_NMAP)

    def _install_with_homebrew(self, spec: ToolSpec) -> InstallResult:
        homebrew = self._homebrew(spec.name)
        if homebrew is None:
            raise QYTraceError(
                f"{spec.name} is a local tool — install it with your system's package manager, not via qytrace"
            )
        brew, formula = homebrew
        up_to_date = self.is_installed(spec.name)
        if not up_to_date:
            brew_install(brew, formula)
        if not self.is_installed(spec.name):  # there, but not linked into Homebrew's bin
            raise QYTraceError(f"Homebrew has {formula}, but it is not on PATH — run `brew link {formula}`")
        version = self.installed_version(spec.name) or "—"
        return InstallResult(spec, self.binary_path(spec.name), version, up_to_date=up_to_date)

    def _install_package(self, spec: ToolSpec, package: PackageInstall) -> InstallResult:
        up_to_date = self.is_installed(spec.name)
        if not up_to_date:
            package.install()
            if not self.is_installed(spec.name):
                raise QYTraceError(f"`{package.shown}` succeeded, but {spec.name} is not on PATH")
        return InstallResult(spec, self.binary_path(spec.name), "—", up_to_date=up_to_date)

    def install_all(self) -> list[InstallResult]:
        """Install every tool QYTrace can, in name order (:meth:`fetchable`); the other
        local tools are the user's to install and are skipped."""
        return [self.install(name) for name in self.registry.names() if self.fetchable(name)]

    def install_chromium(self, *, force: bool = False) -> ChromiumInstallResult:
        """Download the portable Chromium gowitness needs into ``tools_bin/``.

        Reuses the same HTTP client as tool installs. Skips the download when the
        recorded version is already on disk unless ``force``. Raises
        :class:`ChromiumUnsupportedError` on a platform Chrome for Testing does
        not build for.
        """
        from qytrace.manager.chromium import ChromiumInstaller

        installer = ChromiumInstaller(self.client, self.settings.tools_dir, self.mapping)
        return installer.install(force=force)


def _with_python(binary: Path) -> bool:
    """True for a program installed with this Python's packages, like QYTrace itself."""
    return binary.parent == Path(sys.executable).parent


def _python_version(name: str) -> str | None:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return None


def _write_state(path: Path, state: dict[str, str]) -> None:
    """Write an install record whole or not at all — a temp file, then ``os.replace`` —
    so a failed write leaves the record before it."""
    tmp = path.with_name(f"{path.name}.{uuid.uuid4().hex[:8]}.tmp")
    try:
        tmp.write_text(json.dumps(state), encoding="utf-8")
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
