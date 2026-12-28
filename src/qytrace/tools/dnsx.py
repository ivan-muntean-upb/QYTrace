"""dnsx adapter — which names exist in DNS (ProjectDiscovery).

A domain with a wildcard record answers for every name, so each guess would look like a
host. ``-auto-wildcard`` finds such domains and drops the names only the wildcard answers for.
"""

from __future__ import annotations

from qytrace.pipeline.schemas import DnsxResult
from qytrace.plugin import BaseTool, ToolContext, ToolPlugin
from qytrace.tools.targets import hostname_of


class DnsxTool(BaseTool):
    target_prompt = "Hostname"

    @property
    def input_flag(self) -> str | None:
        return "-l"

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [hostname_of(target) for target in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd: list[str] = [
            str(self.binary), "-silent", "-json", "-omit-raw", "-disable-update-check",
            "-a", "-aaaa", "-cname", "-auto-wildcard", *self.static_flags(),
        ]
        cmd += self.rate_args(ctx)  # dnsx: -rate-limit
        target = str(ctx.input_file) if ctx.input_file else hostname_of(ctx.target or "")
        if target:
            cmd += ["-l", target]
        return cmd


PLUGIN = ToolPlugin(contract=1, adapter=DnsxTool, record=DnsxResult)
