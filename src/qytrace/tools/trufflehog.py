"""TruffleHog adapter — leaked keys in public GitHub repositories or a local folder.

The target says where to look: ``https://github.com/<owner>`` scans every public
repository of an organisation or a user, ``https://github.com/<owner>/<repo>`` one of
them with its history, anything else is a local folder.

TruffleHog can check whether a key still works by sending it to the service it belongs
to. ``registry.yaml`` turns that off (``--no-verification``): a scan must not use
someone's credentials unasked. Take the flag out there to turn it on.
"""

from __future__ import annotations

import re
from pathlib import Path

from qytrace.pipeline.schemas import TrufflehogResult
from qytrace.plugin import BaseTool, ToolContext, ToolPlugin, ToolRecord

_GITHUB = re.compile(r"^(?:https?://)?(?:www\.)?github\.com/([\w.-]+)(?:/([\w.-]+?))?(?:\.git)?/?$", re.I)


class TrufflehogTool(BaseTool):
    target_prompt = "github.com/<owner>[/<repo>] or a local folder"

    @classmethod
    def validate_target(cls, target: str) -> None:
        if _GITHUB.match(target) or Path(target).expanduser().is_dir():
            return
        raise ValueError(
            "trufflehog takes a GitHub address (https://github.com/<owner> or https://github.com/<owner>/<repo>) "
            "or an existing local folder."
        )

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        if ctx.inputs or not ctx.target:
            raise ValueError("trufflehog takes one --target: a GitHub address or a local folder.")
        github = _GITHUB.match(ctx.target)
        if github is None:
            source = ["filesystem", str(Path(ctx.target).expanduser())]
        elif github[2]:
            source = ["github", f"--repo=https://github.com/{github[1]}/{github[2]}"]
        else:
            source = ["github", f"--org={github[1]}"]
        return [str(self.binary), *source, "--json", "--no-update", "--log-level=-1", *self.static_flags()]

    def parse_line(self, line: str, lineno: int) -> ToolRecord:
        return TrufflehogResult.read(self.name, line, lineno, redact=self.redact_secrets)


PLUGIN = ToolPlugin(contract=1, adapter=TrufflehogTool, record=TrufflehogResult)
