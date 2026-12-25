"""Custom exception hierarchy for qytrace.

Every failure mode the framework can hit (platform mismatch, tool missing,
network trouble, bad output, unsafe archive) maps to a dedicated exception so
callers can react precisely instead of catching bare ``OSError``/``ValueError``.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # schemas imports this module; the annotation must not
    from qytrace.pipeline.schemas import ToolRecord

__all__ = [
    "QYTraceError",
    "ConfigError",
    "RegistryError",
    "ToolNotFoundError",
    "MissingPackageExecutableError",
    "UnusableExecutableError",
    "UnsupportedPlatformError",
    "DownloadError",
    "ChecksumError",
    "LockError",
    "ArchiveSafetyError",
    "ExecutionError",
    "ParseError",
    "ContextStoreError",
    "ReportError",
    "PreflightError",
]


class QYTraceError(Exception):
    """Base class for all framework errors."""


class ConfigError(QYTraceError):
    """Invalid or unreadable configuration."""


class RegistryError(QYTraceError):
    """Malformed or missing tool registry (``registry.yaml``)."""


class ToolNotFoundError(QYTraceError):
    """Requested tool is not present in ``tools_bin`` or the registry."""


class MissingPackageExecutableError(ToolNotFoundError):
    """A check of the extracted package did not find the expected program."""


class UnusableExecutableError(ToolNotFoundError):
    """A matching file exists but did not pass the local executable check."""


class UnsupportedPlatformError(QYTraceError):
    """A tool offers no asset for the current OS/arch combination."""


class DownloadError(QYTraceError):
    """Downloading a release asset from GitHub failed."""


class ChecksumError(QYTraceError):
    """SHA-256 verification failed for a downloaded archive."""


class LockError(QYTraceError):
    """``tools.lock`` is malformed, out of date for the registry, or cannot be written."""


class ChromiumUnsupportedError(QYTraceError):
    """Chrome for Testing publishes no portable build for the current OS/arch."""


class ArchiveSafetyError(QYTraceError):
    """An archive tried to write outside the extraction directory (Zip Slip)."""


class ExecutionError(QYTraceError):
    """An external tool ran but failed (non-zero exit, crash, OOM, timeout).

    ``partial_records`` holds what the tool emitted before it failed, so a scan
    that times out late still delivers its findings to the report.
    """

    def __init__(
        self,
        message: str,
        *,
        exit_code: int | None = None,
        stderr_tail: Sequence[str] | None = None,
        partial_records: Sequence[ToolRecord] | None = None,
    ) -> None:
        super().__init__(message)
        self.exit_code = exit_code
        self.stderr_tail = list(stderr_tail or [])
        self.partial_records = list(partial_records or [])


class ParseError(QYTraceError):
    """A single output line could not be parsed into a typed record."""


class ContextStoreError(QYTraceError):
    """Reading or writing the JSONL context store failed."""


class ReportError(QYTraceError):
    """Generation of an HTML/JSON report failed."""


class PreflightError(QYTraceError):
    """Stages of a pipeline cannot run as things stand, and ``force_start`` was not given."""

    def __init__(self, blocking: Sequence[tuple[str, str, str]]) -> None:
        #: ``(stage, tool, reason)`` for each stage that cannot run.
        self.blocking = list(blocking)
        super().__init__("; ".join(f"{tool} ({stage}): {reason}" for stage, tool, reason in self.blocking))


class ManifestError(QYTraceError):
    """A manifest plugin's manifest is not valid: the tool cannot be used (``broken``)."""


class ContractError(QYTraceError):
    """A plugin is written for a plugin contract this qytrace does not load (``incompatible``)."""

    def __init__(self, message: str, *, contract: int) -> None:
        #: The contract version the plugin is written for.
        self.contract = contract
        super().__init__(message)


class PluginError(QYTraceError):
    """``plugins.yaml`` cannot be read or written, or names a package that is not installed."""
