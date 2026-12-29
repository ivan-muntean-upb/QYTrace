"""Nmap's version from the package database of each Linux family, without running anything."""

from __future__ import annotations

import sqlite3
import struct
from pathlib import Path

import pytest

from qytrace.config import Settings
from qytrace.manager import ToolManager, package_db
from qytrace.manager.package_db import package_version
from qytrace.manager.platform_map import Mapping
from qytrace.manager.registry import load_registry

_NMAP = Path("/usr/bin/nmap")

_DPKG = """Package: nmap-common
Status: install ok installed
Version: 9.99-1

Package: nmap
Status: {status}
Architecture: amd64
Version: {version}
Depends: nmap-common (= 9.99-1)
"""


@pytest.fixture(autouse=True)
def root(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(package_db, "_ROOT", tmp_path)
    # Merged systems have /usr/bin; elsewhere (macOS, Windows) the path need not resolve to itself.
    monkeypatch.setattr(Path, "resolve", lambda self, strict=False: self)
    return tmp_path


def _write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _rpm(path: Path, name: str, version: str) -> None:
    """A database as rpm writes it, with one package in it."""
    values = f"{name}\0{version}\0".encode()
    index = struct.pack(">4I", 1000, 6, 0, 1) + struct.pack(">4I", 1001, 6, len(name) + 1, 1)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.execute("CREATE TABLE Packages (hnum INTEGER PRIMARY KEY, blob BLOB NOT NULL)")
    connection.execute("CREATE TABLE Name (key TEXT NOT NULL, hnum INTEGER NOT NULL, idx INTEGER NOT NULL)")
    connection.execute("INSERT INTO Packages VALUES (7, ?)", (struct.pack(">2I", 2, len(values)) + index + values,))
    connection.execute("INSERT INTO Name VALUES (?, 7, 0)", (name,))
    connection.commit()
    connection.close()


@pytest.mark.parametrize(
    ("packaged", "shown"),
    [("7.94+git20230807.3be01efb1+dfsg-3build2", "7.94"), ("1:7.80+dfsg1-2", "7.80"), ("7.95-3", "7.95")],
)
def test_debian_and_ubuntu(root: Path, packaged: str, shown: str) -> None:
    _write(root / "var/lib/dpkg/status", _DPKG.format(status="install ok installed", version=packaged))
    assert package_version(_NMAP) == shown


def test_a_removed_package_does_not_count(root: Path) -> None:
    _write(root / "var/lib/dpkg/status", _DPKG.format(status="deinstall ok config-files", version="7.80"))
    assert package_version(_NMAP) is None


@pytest.mark.parametrize("folder", ["usr/lib/sysimage/rpm", "var/lib/rpm"])
def test_fedora_and_red_hat(root: Path, folder: str) -> None:
    _rpm(root / folder / "rpmdb.sqlite", "nmap", "7.92")
    assert package_version(_NMAP) == "7.92"
    assert package_version(Path("/usr/bin/masscan")) is None


def test_arch(root: Path) -> None:
    for name, version in (("nmap-extra", "1.0-1"), ("nmap", "7.98-1")):
        _write(
            root / f"var/lib/pacman/local/{name}-{version}/desc",
            f"%NAME%\n{name}\n\n%VERSION%\n{version}\n\n%BASE%\n{name}\n",
        )
    assert package_version(_NMAP) == "7.98"


@pytest.mark.parametrize("folder", ["lib/apk/db", "usr/lib/apk/db"])
def test_alpine(root: Path, folder: str) -> None:
    _write(root / folder / "installed", "C:Q1x=\nP:nmap-scripts\nV:7.10-r0\n\nC:Q1y=\nP:nmap\nV:7.97-r0\nA:x86_64\n")
    assert package_version(_NMAP) == "7.97"


def test_a_copy_from_elsewhere_has_no_version(root: Path) -> None:
    assert package_version(_NMAP) is None, "no database at all"
    _write(root / "var/lib/dpkg/status", _DPKG.format(status="install ok installed", version="7.94"))
    assert package_version(Path("/usr/local/bin/nmap")) is None, "the user's own build"


def test_a_damaged_database_is_not_an_error(root: Path) -> None:
    _write(root / "usr/lib/sysimage/rpm/rpmdb.sqlite", "not a database, but long enough to be read as one" * 40)
    _write(root / "var/lib/pacman/local/nmap-1/desc", "nothing useful")
    assert package_version(_NMAP) is None


@pytest.mark.parametrize(("system", "version"), [("linux", "7.94"), ("darwin", None)])
def test_the_manager_shows_it(
    root: Path, monkeypatch: pytest.MonkeyPatch, system: str, version: str | None
) -> None:
    _write(root / "var/lib/dpkg/status", _DPKG.format(status="install ok installed", version="7.94+dfsg-1"))
    _write(root / "registry.yaml", "nmap:\n  source: local\n  binary: nmap\n")
    monkeypatch.setattr("qytrace.manager.find_in_path", lambda cmd: str(_NMAP) if cmd == "nmap" else None)
    monkeypatch.setattr("qytrace.manager.find_beside_python", lambda cmd: None)
    manager = ToolManager(Settings(root_dir=root), load_registry(root / "registry.yaml"), Mapping(system, "amd64"))

    assert manager.installed_version("nmap") == version
    assert manager.source("nmap") == "nmap.org"
