"""A private copy of Nmap on Windows, for the user's own account.

Nmap publishes no portable Windows build. Its installer needs an administrator and
cannot run unattended, because the free edition of its capture driver, Npcap, asks
questions. So the installer is not run: it is downloaded from nmap.org and unpacked into
``tools_bin/nmap/`` with 7-Zip, which is fetched for that and removed again. Every
download is pinned here by its SHA-256.

Nothing is installed system-wide, and Npcap is not installed at all. Without it Nmap
connects to a port the ordinary way, which finds services and versions just as well; its
raw scans (``-sS``, ``-O``) need the official installer. That copy, once on PATH, is the
one QYTrace uses.
"""

from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path

from qytrace.exceptions import ChecksumError, QYTraceError
from qytrace.logging import get_logger
from qytrace.manager.github_client import GitHubClient
from qytrace.manager.platform_map import Mapping
from qytrace.manager.swap import clear_leftovers, remove_tree, swap_in
from qytrace.manager.verify import sha256_hex

__all__ = ["VERSION", "WindowsNmap"]

LOG = get_logger("manager.nmap_windows")

VERSION = "7.993"


@dataclass(frozen=True)
class _Pinned:
    url: str
    sha256: str

    @property
    def name(self) -> str:
        return self.url.rsplit("/", 1)[1]


#: https://nmap.org/dist/sigs/nmap-<version>-setup.exe.digest.txt has the same hash.
_SETUP = _Pinned(
    f"https://nmap.org/dist/nmap-{VERSION}-setup.exe",
    "22e5928d1738a1b94ffd3643014f52cb87d467dbec4cff9e5f721fe0b3782f1b",
)
_7ZIP = "https://github.com/ip7z/7zip/releases/download/26.06/"
#: The small 7-Zip reads only its own format: enough to unpack the full one, which reads
#: Nmap's installer. Both are the 32-bit builds, which run on every Windows.
_7ZR = _Pinned(_7ZIP + "7zr.exe", "e80db2dad715a6c5adabe292d31ed54e11f4e9b99ca349827b50573b175891bc")
_7Z = _Pinned(_7ZIP + "7z2606.exe", "5e38f80c3752de43887e7a99ad10668c14bf64dcc929a636510b54616ea7dec7")

#: What Nmap needs to run, of everything in its installer (Zenmap, Ncat, Npcap, …).
_WANTED = (
    "nmap.exe", "*.dll", "nmap-*", "nse_main.lua", "nselib", "scripts", "ca-bundle.crt",
    "LICENSE", "3rd-party-licenses.txt", "licenses",
)
#: Microsoft's runtime, which the installer brings along and a fresh Windows lacks. The
#: files are three packages deep: the redistributable, its cabinet, the runtime's cabinet.
_REDISTRIBUTABLE = "$PLUGINSDIR/vc_redist.x86.exe"
_RUNTIME = ("msvcp140.dll", "vcruntime140.dll")

_UNPACK_TIMEOUT = 300


class WindowsNmap:
    """Installs and finds the copy of Nmap in ``tools_dir/nmap/``."""

    def __init__(self, client: GitHubClient, tools_dir: Path) -> None:
        self.client = client
        self.tools_dir = tools_dir

    @staticmethod
    def offered(binary: str, mapping: Mapping) -> bool:
        """True when this module can install ``binary`` on ``mapping``'s platform."""
        return binary == "nmap" and mapping.os_name == "windows"

    @staticmethod
    def executable(tools_dir: Path) -> Path | None:
        """The installed copy, or ``None``."""
        binary = tools_dir / "nmap" / "nmap.exe"
        return binary if binary.is_file() else None

    def install(self) -> Path:
        """Download, check and unpack Nmap; returns its executable. The new copy replaces
        an installed one only after it has run, so a failure leaves the old one working."""
        self.tools_dir.mkdir(parents=True, exist_ok=True)
        clear_leftovers(self.tools_dir, "nmap")
        # Beside the target, so the last step is a rename; the name is one clear_leftovers knows.
        work = Path(tempfile.mkdtemp(prefix=".nmap.staging-", dir=self.tools_dir))
        try:
            fresh = self._unpack(work)
            _run([str(fresh / "nmap.exe"), "--version"], "start the unpacked nmap")
            swap_in(fresh, self.tools_dir / "nmap")
        finally:
            remove_tree(work)
        binary = self.executable(self.tools_dir)
        if binary is None:  # an antivirus took it away
            raise QYTraceError("nmap.exe disappeared after it was unpacked: check your antivirus's quarantine")
        return binary

    def _fetch(self, item: _Pinned, folder: Path) -> Path:
        path = folder / item.name
        self.client.download(item.url, path)
        actual = sha256_hex(path)
        if actual != item.sha256:
            raise ChecksumError(f"SHA-256 mismatch for {item.url}: expected {item.sha256}, got {actual}")
        return path

    def _unpack(self, work: Path) -> Path:
        """Nmap and its runtime libraries in ``work/nmap``."""
        small, full = self._fetch(_7ZR, work), self._fetch(_7Z, work)
        setup = self._fetch(_SETUP, work)
        _extract(small, full, work / "7z", "7z.exe", "7z.dll")
        seven_zip = work / "7z" / "7z.exe"

        nmap = work / "nmap"
        _extract(seven_zip, setup, nmap, *_WANTED, _REDISTRIBUTABLE)
        redistributable = nmap.joinpath(*_REDISTRIBUTABLE.split("/"))
        _extract(seven_zip, redistributable, work / "vc", "-t#")  # -t#: the parts glued to the program
        for cabinet in sorted((work / "vc").glob("*.cab")):
            _extract(seven_zip, cabinet, work / "vc" / cabinet.stem)
        for library in _RUNTIME:
            shutil.move(_runtime_library(seven_zip, work / "vc", library), nmap / library)
        remove_tree(redistributable.parent)
        return nmap


def _runtime_library(seven_zip: Path, folder: Path, name: str) -> Path:
    """``name`` out of the cabinets in ``folder``, where it is called ``<name>_x86``."""
    member = f"{name}_x86"
    out = folder / "runtime"
    for part in sorted(folder.glob("*/a*")):
        with part.open("rb") as handle:
            if handle.read(4) != b"MSCF":  # not a cabinet
                continue
        _extract(seven_zip, part, out, member)
        if (out / member).is_file():
            return out / member
    raise QYTraceError(f"nmap's installer has no {name}")


def _extract(seven_zip: Path, archive: Path, out: Path, *wanted: str) -> None:
    """Unpack ``wanted`` (or everything) from ``archive`` into ``out``."""
    _run([str(seven_zip), "x", "-y", "-bso0", "-bsp0", f"-o{out}", str(archive), *wanted], f"unpack {archive.name}")


def _run(command: list[str], what: str) -> None:
    from qytrace.pipeline.executor import tool_environment  # that package imports this one

    LOG.debug("nmap: %s", what)
    try:
        done = subprocess.run(
            command,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=tool_environment([]),
            timeout=_UNPACK_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise QYTraceError(f"could not {what}: {exc}") from exc
    if done.returncode:
        said = (done.stderr or done.stdout).strip().splitlines()
        raise QYTraceError(f"could not {what} (exit code {done.returncode}){': ' + said[-1] if said else ''}")
