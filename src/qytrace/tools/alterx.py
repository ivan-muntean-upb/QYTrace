"""AlterX adapter — guesses subdomains from the ones already known (ProjectDiscovery).

``api.example.com`` suggests ``api-dev.example.com``, ``staging.api.example.com`` and
hundreds more. Nothing is sent anywhere: the names are guesses until dnsx resolves them.
"""

from __future__ import annotations

from qytrace.pipeline.schemas import CANDIDATE, HostResult
from qytrace.plugin import BaseTool, ParseError, ToolContext, ToolPlugin, ToolRecord
from qytrace.tools.targets import hostname_of


class AlterxTool(BaseTool):
    target_prompt = "Known subdomain"

    @property
    def input_flag(self) -> str | None:
        return "-list"

    def prepare_inputs(self, inputs: list[str]) -> list[str]:
        return [hostname_of(target) for target in inputs]

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        cmd: list[str] = [str(self.binary), "-silent", "-disable-update-check", *self.static_flags()]
        target = str(ctx.input_file) if ctx.input_file else hostname_of(ctx.target or "")
        if target:
            cmd += ["-list", target]
        return cmd

    def parse_line(self, line: str, lineno: int) -> ToolRecord:
        """One guessed name per line, as plain text."""
        name = line.strip().lower()
        if not name or " " in name or "." not in name:
            raise ParseError(f"[{self.name}:{lineno}] not a hostname")
        return HostResult(
            tool=self.name, line_number=lineno, raw=line, host=name, source="guess", target=name, kind=CANDIDATE
        )


PLUGIN = ToolPlugin(contract=1, adapter=AlterxTool, record=HostResult)
