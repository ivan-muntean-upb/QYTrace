"""Katana adapter — crawls a site and lists the addresses it links to (ProjectDiscovery).

It follows links, forms and the endpoints named in JavaScript files, starting from
each live site, and never leaves the host it was given: with Katana's own default
(the whole registered domain) a crawl would walk into hosts ``--exclude`` keeps out.
"""

from __future__ import annotations

from qytrace.pipeline.schemas import KatanaResult
from qytrace.plugin import BaseTool, ToolContext, ToolPlugin


class KatanaTool(BaseTool):
    target_prompt = "Site URL"

    @property
    def input_flag(self) -> str | None:
        return "-list"

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd: list[str] = [
            str(self.binary), "-silent", "-jsonl", "-omit-raw", "-omit-body", "-disable-update-check",
            "-js-crawl", "-field-scope", "fqdn", *self.static_flags(),
        ]
        cmd += self.rate_args(ctx)  # katana: -rate-limit
        target = str(ctx.input_file) if ctx.input_file else ctx.target
        if target:
            cmd += ["-list", target]
        return cmd


PLUGIN = ToolPlugin(contract=1, adapter=KatanaTool, record=KatanaResult)
