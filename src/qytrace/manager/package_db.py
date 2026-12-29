"""The version of a program a Linux distribution installed, read from its package database.

A ``source: local`` tool such as Nmap leaves no install record of ours, but the package
manager keeps one. It is read as a file: listing the tools promises to run nothing, neither
the program nor the package manager.
"""

from __future__ import annotations

import functools
import re
import struct
from collections.abc import Callable
from pathlib import Path

from qytrace.logging import get_logger

__all__ = ["package_version"]

LOG = get_logger("manager.package_db")

_ROOT = Path("/")
#: The upstream part of a package version: 7.94 in ``1:7.94+git20230807-3build2``.
_UPSTREAM = re.compile(r"(?:\d+:)?(\d+(?:\.\d+)+)")
#: rpm's number for the version in a package header.
_RPM_VERSION = 1001


def package_version(binary: Path) -> str | None:
    """The version of the package that has the name of ``binary``, or ``None``. Packages
    install into ``/usr/bin``, so a copy from anywhere else is not theirs."""
    if binary.parent.resolve() != Path("/usr/bin"):
        return None
    for name, read in _DATABASES:
        database = _ROOT / name
        try:
            version = _read(read, database, binary.name, database.stat().st_mtime_ns)
        except OSError:  # another distribution's, or not readable
            continue
        if version is not None:
            return version
    return None


@functools.lru_cache(maxsize=32)
def _read(read: Callable[[Path, str], str], database: Path, package: str, _changed: int) -> str | None:
    """One answer, kept until the database changes: the menu asks on every redraw."""
    try:
        found = _UPSTREAM.match(read(database, package))
    except (ValueError, IndexError, struct.error) as exc:
        LOG.debug("cannot read %s: %s", database, exc)
        return None
    return found[1] if found else None


def _dpkg(database: Path, package: str) -> str:
    """Debian, Ubuntu: one file of ``Key: value`` paragraphs. A removed package can stay in it."""
    return _paragraph(database, f"Package: {package}", "Version: ", needs="Status: install ok installed")


def _apk(database: Path, package: str) -> str:
    """Alpine: the same, with one-letter keys."""
    return _paragraph(database, f"P:{package}", "V:")


def _paragraph(database: Path, package: str, version: str, *, needs: str = "") -> str:
    for paragraph in database.read_text(encoding="utf-8", errors="replace").split("\n\n"):
        lines = paragraph.splitlines()
        if package in lines and (not needs or needs in lines):
            return next((line.removeprefix(version) for line in lines if line.startswith(version)), "")
    return ""


def _pacman(database: Path, package: str) -> str:
    """Arch: a directory for every package, with a ``desc`` file of ``%KEY%`` and value lines."""
    for desc in database.glob(f"{package}-*/desc"):
        lines = desc.read_text(encoding="utf-8", errors="replace").splitlines()
        if lines[lines.index("%NAME%") + 1] == package:
            return lines[lines.index("%VERSION%") + 1]
    return ""


def _rpm(database: Path, package: str) -> str:
    """Fedora, RHEL: SQLite, with every package's header as rpm's own binary record."""
    try:
        import sqlite3
    except ImportError:  # a Python built without it
        return ""
    try:
        connection = sqlite3.connect(f"{database.as_uri()}?immutable=1", uri=True)
        try:
            row = connection.execute(
                "SELECT blob FROM Packages JOIN Name USING (hnum) WHERE key = ? LIMIT 1", (package,)
            ).fetchone()
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise ValueError(str(exc)) from exc
    if row is None:
        return ""
    # Two counts, then 16 bytes for each tag (number, type, offset, count), then the values.
    header = bytes(row[0])
    tags = struct.unpack_from(">I", header)[0]
    for index in range(tags):
        tag, _, offset, _ = struct.unpack_from(">4I", header, 8 + 16 * index)
        if tag == _RPM_VERSION:
            start = 8 + 16 * tags + offset
            return header[start : header.index(b"\0", start)].decode()
    return ""


_DATABASES: tuple[tuple[str, Callable[[Path, str], str]], ...] = (
    ("var/lib/dpkg/status", _dpkg),
    ("usr/lib/sysimage/rpm/rpmdb.sqlite", _rpm),
    ("var/lib/rpm/rpmdb.sqlite", _rpm),
    ("var/lib/pacman/local", _pacman),
    ("lib/apk/db/installed", _apk),
    ("usr/lib/apk/db/installed", _apk),
)
