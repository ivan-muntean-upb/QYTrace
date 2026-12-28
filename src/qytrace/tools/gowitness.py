"""Gowitness adapter — headless-browser screenshots of web pages.

Screenshots ``ctx.target`` URLs one by one (``per_target``). Targets gowitness
v3, whose command is ``scan single -u <url>`` (v2's bare ``single`` no longer
exists). Its ``--write-stdout`` prints only the URL of each page it captured; the
image name, title and status go to the ``--write-jsonl-file`` of that process. So
the adapter is ``buffered``: once gowitness exits, each URL on stdout is looked up
in the result file written for it. Images land in ``--screenshot-path``.

gowitness drives a headless Chrome/Chromium. Chrome is not a portable binary,
so — following the same graceful-degradation rule as RustScan's optional Nmap —
the adapter checks for it up front and raises a clear, actionable error when it
is absent, instead of letting gowitness fail with a cryptic exit code and a
wall of usage text.
"""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import uuid
import weakref
from pathlib import Path

from qytrace.exceptions import ToolNotFoundError
from qytrace.logging import get_logger
from qytrace.pipeline.schemas import GowitnessResult
from qytrace.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord, ToolSpec

LOG = get_logger("tools.gowitness")

#: Executable names gowitness / chromedp look for on PATH.
_CHROME_NAMES = ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "chrome")

#: Common install locations that are not usually on PATH (Windows/macOS).
_CHROME_PATHS = (
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files\Chromium\Application\chrome.exe",
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
)


def _find_chrome(tools_dir: Path | None = None) -> str | None:
    """Return a Chrome/Chromium executable path, or ``None`` if none is found.

    A portable Chromium installed by the framework under ``tools_dir`` takes
    precedence over a system Chrome, so ``qytrace init`` fully provisions the
    screenshot stage without depending on what the host happens to have.
    """
    if tools_dir is not None:
        from qytrace.manager.chromium import find_chromium
        from qytrace.manager.platform_map import get_target

        managed = find_chromium(tools_dir, get_target())
        if managed:
            return managed
    for name in _CHROME_NAMES:
        found = shutil.which(name)
        if found:
            return found
    local = os.environ.get("LOCALAPPDATA")
    extra = [Path(local) / r"Google\Chrome\Application\chrome.exe"] if local else []
    for candidate in [Path(p) for p in _CHROME_PATHS] + extra:
        if candidate.is_file():
            return str(candidate)
    return None


#: Said once, by both the pre-flight and the stage that would fail.
_NO_CHROME = (
    "Gowitness needs a headless Chrome/Chromium, which was not found. "
    "Run `qytrace init` to download a portable Chromium automatically, or "
    "install Google Chrome (winget install Google.Chrome / brew install --cask "
    "google-chrome / apt install chromium) and run again."
)


class GowitnessTool(BaseTool):
    per_target = True
    # The result file is complete only once gowitness has exited.
    buffered = True

    def __init__(self, spec: ToolSpec, binary: Path) -> None:
        super().__init__(spec, binary)
        self._results_dir: Path | None = None
        #: URL as given to gowitness → the JSONL file that process writes.
        self._results: dict[str, Path] = {}

    @classmethod
    def missing_requirement(cls, tools_dir: Path | None = None) -> str | None:
        return None if _find_chrome(tools_dir) is not None else _NO_CHROME

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        targets = ctx.inputs if ctx.inputs else ([ctx.target] if ctx.target else [])
        if not targets:
            raise ToolNotFoundError("Gowitness needs at least one target URL.")
        chrome = _find_chrome(self._tools_dir())
        if chrome is None:
            raise ToolNotFoundError(_NO_CHROME)
        base = targets[0]
        if not base.startswith(("http://", "https://")):
            base = f"https://{base}"
        # Inside the session, so the images sit next to the report and go with
        # it when the user declines to save; relative to the CWD only without one.
        screenshots = str(ctx.output_dir / "screenshots") if ctx.output_dir else "screenshots"
        return [
            str(self.binary),
            "scan",
            "single",
            "-u",
            base,
            "--chrome-path",
            chrome,
            "--screenshot-path",
            screenshots,
            "--write-stdout",
            "--write-jsonl",
            "--write-jsonl-file",
            str(self._result_file(base)),
            # The page itself and its request log are not part of a record.
            "--skip-html",
            "--skip-network-logs",
            "-q",
            *self.static_flags(),
        ]

    def _result_file(self, url: str) -> Path:
        """A fresh file for the results of ``url``, removed along with this adapter."""
        if self._results_dir is None:
            self._results_dir = Path(tempfile.mkdtemp(prefix="qytrace-gowitness-"))
            weakref.finalize(self, shutil.rmtree, self._results_dir, ignore_errors=True)
        path = self._results_dir / f"{uuid.uuid4().hex}.jsonl"
        self._results[url] = path
        return path

    def parse_output(self, text: str) -> list[ToolRecord]:
        """One record per captured page: stdout names its URL, the result file the rest."""
        records: list[ToolRecord] = []
        for url in filter(None, map(str.strip, text.splitlines())):
            lines = self._result_lines(url)
            if not lines:  # the page was captured, though its details are lost
                records.append(
                    GowitnessResult(
                        tool=self.name, line_number=len(records) + 1, raw=url, url=url, target=url, kind="screenshot"
                    )
                )
            for line in lines:
                record = self.parse_line(line, len(records) + 1)
                if isinstance(record, GowitnessResult) and not record.filename:
                    # The page loaded, the capture failed: there is no image to list.
                    reason = str(json.loads(line).get("failed_reason") or "no reason given")
                    LOG.warning("gowitness: no screenshot of %s: %s", url, reason)
                    continue
                records.append(record)
        return records

    def _result_lines(self, url: str) -> list[str]:
        path = self._results.pop(url, None)
        if path is None:
            return []
        try:
            content = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return []
        return [line for line in content.split("\n") if line.strip()]

    def _tools_dir(self) -> Path | None:
        """``tools_bin/`` inferred from the installed binary (``tools_bin/gowitness/...``)."""
        parent = self.binary.parent
        return parent.parent if parent.name == self.name else parent

    @property
    def input_flag(self) -> str | None:
        return None


PLUGIN = ToolPlugin(contract=1, adapter=GowitnessTool, record=GowitnessResult)
