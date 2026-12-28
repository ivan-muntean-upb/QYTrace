"""Replacing an installed directory with a new one, keeping the old until that worked.

Shared by the tool installer and the Chromium installer: ``tools_dir/<name>/`` is
unpacked beside itself in ``.<name>.staging-*``, and the installed version passes
through ``.<name>.previous-*`` on its way out.
"""

from __future__ import annotations

import shutil
import uuid
from pathlib import Path

from qytrace.exceptions import DownloadError
from qytrace.logging import get_logger

__all__ = ["clear_leftovers", "remove_tree", "swap_in", "unlink_or_park"]

LOG = get_logger("manager.swap")


def swap_in(staging: Path, installed: Path) -> None:
    """Put the unpacked new version in ``installed``'s place: the old one moves
    aside first and is removed after, and a swap that fails — or is interrupted —
    puts it back. If even that fails, it stays aside, and the next install puts it
    back first (:func:`clear_leftovers`). (Windows renames a directory even while
    a tool inside it runs.)"""
    previous: Path | None = None
    if installed.exists():
        previous = installed.with_name(f".{installed.name}.previous-{uuid.uuid4().hex[:8]}")
        try:
            installed.rename(previous)
        except OSError as exc:
            raise DownloadError(f"could not move the installed {installed.name} aside: {exc}") from exc
    try:
        staging.rename(installed)
    except BaseException as exc:
        if previous is not None:
            try:
                previous.rename(installed)
            except OSError as undo:
                LOG.warning(
                    "%s: the installed version stays in %s (%s)", installed.name, previous.name, undo
                )
        if isinstance(exc, OSError):
            raise DownloadError(f"could not put the new {installed.name} in place: {exc}") from exc
        raise
    if previous is not None:
        remove_tree(previous)


def clear_leftovers(tools_dir: Path, name: str) -> None:
    """Undo what an interrupted earlier install of ``name`` left beside it: an
    installed version it had moved aside goes back in place when nothing took
    that place; anything else is removed."""
    installed = tools_dir / name
    for path in sorted(tools_dir.glob(f".{name}.previous-*")):
        if not installed.exists():
            path.rename(installed)
        else:
            remove_tree(path)
    for path in list(tools_dir.glob(f".{name}.staging-*")):
        remove_tree(path)


def remove_tree(path: Path) -> None:
    """Remove ``path``: a file, or a directory and everything in it.

    A file Windows still holds open is parked under a ``.stale-*`` name (see
    :func:`unlink_or_park`), so it no longer shadows a binary of the same name;
    ``rmtree`` then leaves it, and its directory, in place.
    """
    if path.is_dir():
        for item in list(path.rglob("*")):
            if item.is_file():
                unlink_or_park(item)
        shutil.rmtree(path, ignore_errors=True)
    elif path.exists():
        unlink_or_park(path)


def unlink_or_park(path: Path) -> None:
    """Delete ``path``; if Windows holds it open (running exe, AV scan), rename it aside.

    Windows refuses to delete a mapped executable but does allow renaming
    it, so parking the stale file frees its name for the fresh extract; the
    parked copy is removed if possible and otherwise left as harmless clutter.
    """
    try:
        path.unlink()
        return
    except PermissionError:
        pass
    parked = path.with_name(f"{path.name}.stale-{uuid.uuid4().hex[:8]}")
    path.replace(parked)
    try:
        parked.unlink()
    except OSError:  # still locked — a different name, so it no longer shadows the new binary
        pass
