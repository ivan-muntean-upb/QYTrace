"""URLFinder adapter — addresses web archives remember for a host (ProjectDiscovery).

Passive: it asks the Wayback Machine, Common Crawl and AlienVault, never the host. What
it prints is history, so each address is a candidate until something opens it — in the
``deep-recon`` pipeline httpx does.
"""

from __future__ import annotations

from qytrace.pipeline.schemas import UrlfinderResult
from qytrace.plugin import BaseTool, ToolContext, ToolPlugin
from qytrace.tools.targets import hostname_of

#: Pictures, fonts, styles and films: an archive is full of them, and an old one says nothing.
_STATIC = r"(?i)\.(png|jpe?g|gif|svg|webp|avif|ico|bmp|css|woff2?|ttf|otf|eot|mp[34]|webm|avi|mov)([?#]|$)"


class UrlfinderTool(BaseTool):
    target_prompt = "Domain or host"

    @property
    def input_flag(self) -> str | None:
        return "-list"

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [hostname_of(target) for target in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd: list[str] = [
            str(self.binary), "-silent", "-jsonl", "-disable-update-check",
            "-url-out-scope", _STATIC, *self.static_flags(),
        ]
        target = str(ctx.input_file) if ctx.input_file else hostname_of(ctx.target or "")
        if target:
            cmd += ["-list", target]
        return cmd


PLUGIN = ToolPlugin(contract=1, adapter=UrlfinderTool, record=UrlfinderResult)
