"""Private local files for settings, session records and report exports.

Callers choose a trusted parent directory. Reject links at the session and
file boundary, including Windows reparse points. Do not chmod unrelated files.
"""

from __future__ import annotations

import os
import re
import stat
import sys
import tempfile
from io import TextIOWrapper
from pathlib import Path
from typing import Any


def checked_session(session: str) -> str:
    """A portable, single directory name, including when used outside the CLI."""
    if (
        not session
        or session[-1] in ". "
        or not session.isprintable()
        or any(c in session for c in '/\\:<>"|?*')
        or re.fullmatch(
            r"CON|PRN|AUX|NUL|(?:COM|LPT)[1-9¹²³]", session.split(".")[0].rstrip(), re.I
        )
    ):
        raise ValueError("a session must be a plain directory name under reports/")
    return session


def _link(info: os.stat_result) -> bool:
    return stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    )


def session_path(root: Path, name: str) -> Path:
    path = root / checked_session(name)
    try:
        info = path.lstat()
    except FileNotFoundError:
        return path
    if _link(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("a session must be a plain directory name under reports/")
    return path


def _regular(path: Path) -> os.stat_result:
    info = path.lstat()
    if _link(info) or not stat.S_ISREG(info.st_mode):
        raise OSError("Expected a regular file without links.")
    return info


def _open(path: Path, *, append: bool = False) -> int:
    flags = getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
    flags |= (os.O_WRONLY | os.O_APPEND) if append else os.O_RDONLY
    try:
        before = _regular(path)
    except FileNotFoundError:
        if not append:
            raise
        return os.open(path, flags | os.O_CREAT | os.O_EXCL, 0o600)
    fd = os.open(path, flags)
    try:
        actual = os.fstat(fd)
        if not stat.S_ISREG(actual.st_mode) or not os.path.samestat(before, actual):
            raise OSError("File changed while opening.")
        if append:
            if actual.st_nlink != 1:
                raise OSError("Cannot append to a shared file.")
            if sys.platform != "win32" and actual.st_mode & 0o077:
                os.fchmod(fd, 0o600)
    except BaseException:
        os.close(fd)
        raise
    return fd


def read_regular(path: Path, limit: int) -> bytes:
    """Return up to limit + 1 bytes so callers can distinguish truncated input."""
    with os.fdopen(_open(path), "rb") as stream:
        return stream.read(limit + 1)


def file_edges(path: Path) -> tuple[int, bytes, bytes]:
    """Read only the first and last 512 bytes of a local regular file."""
    length = 512
    with os.fdopen(_open(path), "rb", buffering=0) as stream:
        size = os.fstat(stream.fileno()).st_size
        head = stream.read(length)
        stream.seek(max(0, size - length))
        return size, head, stream.read(length)


def append_private(path: Path) -> TextIOWrapper[Any]:
    return open(_open(path, append=True), "a", encoding="utf-8")


def write_private(path: Path, text: str) -> None:
    """Write a complete sibling first. A failed write leaves the old file untouched."""
    try:
        previous = _regular(path)
    except FileNotFoundError:
        pass
    else:
        if previous.st_nlink != 1 or not previous.st_mode & 0o222:
            raise OSError("Refusing to replace a shared or read-only file.")
    fd, temp = tempfile.mkstemp(dir=path.parent, prefix=".qytrace-", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
        os.replace(temp, path)
    except BaseException:
        Path(temp).unlink(missing_ok=True)
        raise
