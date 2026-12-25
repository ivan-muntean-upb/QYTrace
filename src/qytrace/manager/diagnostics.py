"""Short local failure codes. Never persist raw exceptions, URLs or credentials."""

from __future__ import annotations

import errno
import hashlib
from pathlib import Path

import httpx

from qytrace._files import read_regular, write_private
from qytrace.exceptions import (
    ArchiveSafetyError,
    ChecksumError,
    ChromiumUnsupportedError,
    DownloadError,
    LockError,
    MissingPackageExecutableError,
    QYTraceError,
    ToolNotFoundError,
    UnsupportedPlatformError,
    UnusableExecutableError,
)
from qytrace.manager.packages import FormatError

REASONS = {
    "checksum": "Package checksum differs from the lock file.",
    "unsafe": "Archive contains an unsafe entry.",
    "platform": "No matching package for this platform.",
    "lock": "The package lock is missing, invalid or outdated.",
    "format": "Package format cannot be extracted here.",
    # Older builds used one code for multiple stages. Do not infer the stage when reading it.
    "contents": "Program unavailable. The older record did not identify the failed step.",
    "lookup_missing": "Required program or input not found.",
    "package_missing": "Expected program not found after extraction.",
    "unusable": "A matching file was found but failed the executable check.",
    "corrupt": "Archive is corrupt or incomplete.",
    "limit": "Unpacked size exceeds the configured limit.",
    "download": "Download or package verification failed.",
    "timeout": "The download timed out.",
    "offline": "Could not connect to the package server.",
    "rate": "The package server is limiting requests (HTTP 429).",
    "denied": "The package server denied access (HTTP 401 or 403).",
    "not_found": "The requested release or file was not found (HTTP 404).",
    "server": "Temporary error on the package server (HTTP 5xx).",
    "disk_full": "No free disk space for the package.",
    "permissions": "Local file access denied.",
    "storage": "Local file could not be read or written.",
    "other": "Installation did not complete.",
}


def failure_code(exc: QYTraceError | OSError) -> str:
    if isinstance(exc, ChecksumError):
        return "checksum"
    if isinstance(exc, ArchiveSafetyError):
        return "unsafe"
    if isinstance(exc, (UnsupportedPlatformError, ChromiumUnsupportedError)):
        return "platform"
    if isinstance(exc, LockError):
        return "lock"
    if isinstance(exc, FormatError):
        return "format"
    if isinstance(exc, MissingPackageExecutableError):
        return "package_missing"
    if isinstance(exc, UnusableExecutableError):
        return "unusable"
    if isinstance(exc, ToolNotFoundError):
        return "lookup_missing"
    cause = exc.__cause__
    if isinstance(cause, httpx.HTTPStatusError):
        status = cause.response.status_code
        if status >= 500:
            return "server"
        return {401: "denied", 403: "denied", 404: "not_found", 429: "rate"}.get(status, "download")
    if isinstance(cause, httpx.TimeoutException):
        return "timeout"
    if isinstance(cause, httpx.ConnectError):
        return "offline"
    disk_error = exc if isinstance(exc, OSError) else cause
    if isinstance(disk_error, PermissionError):
        return "permissions"
    if isinstance(disk_error, OSError):
        return "disk_full" if disk_error.errno == errno.ENOSPC else "storage"
    if isinstance(exc, DownloadError):
        message = str(exc)
        if message.startswith(("corrupt archive", "Size mismatch:")):
            return "corrupt"
        if "would extract to" in message:
            return "limit"
        if "has no locked asset" in message:
            return "platform"
        return "download"
    return "other"


def failure_message(exc: QYTraceError | OSError) -> str:
    """Use category text instead of a URL, HTTP response body or private path."""
    if isinstance(exc, FormatError):
        return str(exc)
    code = failure_code(exc)
    return str(exc) if code == "other" else REASONS[code]


def _file(cache: Path, name: str) -> Path:
    key = hashlib.sha256(name.encode("utf-8")).hexdigest()
    return cache / f"last-install-{key}.txt"


def record_result(cache: Path, name: str, error: QYTraceError | OSError | None) -> None:
    """A failed cache write must not hide the original outcome."""
    path = _file(cache, name)
    try:
        if error is None:
            path.unlink(missing_ok=True)
        else:
            cache.mkdir(parents=True, exist_ok=True)
            write_private(path, failure_code(error))
    except OSError:
        pass


def last_failure(cache: Path, name: str) -> str:
    try:
        code = read_regular(_file(cache, name), 32).decode("ascii")
    except (OSError, UnicodeError):
        return ""
    return REASONS.get(code, "")
