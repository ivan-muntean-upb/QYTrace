"""Package catalogue and bounded local file identification. Never mount or launch a file."""

from __future__ import annotations

import importlib
import sys
from dataclasses import dataclass
from pathlib import Path

from qytrace._files import file_edges
from qytrace.exceptions import DownloadError


class FormatError(DownloadError):
    """The container is known, but cannot be extracted by this installer."""


def _zstd_available() -> bool:
    if sys.version_info < (3, 14):
        return False
    try:
        importlib.import_module("compression.zstd")
    except ImportError:
        return False
    return True


@dataclass(frozen=True)
class Format:
    name: str
    endings: tuple[str, ...]
    kind: str
    signatures: tuple[bytes, ...] = ()
    explanation: str = ""


# Longest suffixes first so a gzip-compressed tar is distinguished from a stream.
_ZSTD = _zstd_available()
FORMATS = (
    Format("ZIP", (".zip",), "zip", (b"PK\x03\x04", b"PK\x05\x06")),
    Format("TAR", (".tar",), "tar"),
    Format("TAR + gzip", (".tar.gz", ".tgz", ".tar.gzip"), "tar", (b"\x1f\x8b",)),
    Format("TAR + bzip2", (".tar.bz2", ".tbz2", ".tbz", ".tar.bzip2"), "tar", (b"BZh",)),
    Format("TAR + XZ", (".tar.xz", ".txz"), "tar", (b"\xfd7zXZ\x00",)),
    Format(
        "TAR + Zstd",
        (".tar.zst", ".tzst"),
        "tar" if _ZSTD else "inspect",
        (b"\x28\xb5\x2f\xfd",),
        "" if _ZSTD else "This Python runtime lacks TAR + Zstd support.",
    ),
    Format(
        "macOS disk image", (".dmg",), "inspect", explanation="QYTrace does not mount disk images."
    ),
    Format(
        "macOS package",
        (".pkg", ".mpkg"),
        "inspect",
        (b"xar!",),
        "A macOS package can run installation scripts. QYTrace leaves it unopened.",
    ),
    Format("7-Zip", (".7z",), "inspect", (b"7z\xbc\xaf\x27\x1c",)),
    Format("RAR", (".rar",), "inspect", (b"Rar!\x1a\x07",)),
    Format("gzip stream", (".gz",), "inspect", (b"\x1f\x8b",)),
    Format("bzip2 stream", (".bz2",), "inspect", (b"BZh",)),
    Format("XZ stream", (".xz",), "inspect", (b"\xfd7zXZ\x00",)),
    Format("Zstd stream", (".zst",), "inspect", (b"\x28\xb5\x2f\xfd",)),
    Format("Windows installer", (".msi",), "inspect", (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",)),
)


def by_filename(name: str) -> Format | None:
    lower = name.casefold()
    return next((fmt for fmt in FORMATS if lower.endswith(fmt.endings)), None)


def inspect_package(path: Path) -> tuple[str, str, str]:
    """Report outer container evidence only. A header cannot verify package contents."""
    size, head, tail = file_edges(path)
    expected = by_filename(path.name)
    observed: str | None = None
    if size >= 512 and tail[:4] == b"koly":
        observed = "DMG (UDIF)"
        matches = expected is not None and ".dmg" in expected.endings
    elif head[257:262] == b"ustar":
        observed = "TAR"
        matches = expected is not None and expected.name == "TAR"
    else:
        matches = bool(expected and expected.signatures and head.startswith(expected.signatures))
        # Use the outer stream name even if the extension suggests a tar inside.
        for fmt in reversed(FORMATS):
            if fmt.signatures and head.startswith(fmt.signatures):
                observed = fmt.name
                break
    if not size:
        return "empty", "No data", "The selected file is empty."
    if not observed:
        return (
            "unknown",
            "Unrecognized header",
            "The format cannot be confirmed from the file header.",
        )
    if expected is None:
        return "unknown", observed, "The filename has no recognized package extension."
    if not matches:
        return "mismatch", observed, f"The filename suggests {expected.name}. The header differs."
    if expected.kind == "inspect":
        return (
            "inspect only",
            observed,
            expected.explanation or "The installer cannot unpack this format.",
        )
    return (
        "recognized",
        observed,
        "Container header matches. Contents and signatures have not been verified.",
    )
