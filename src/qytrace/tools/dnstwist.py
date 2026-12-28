"""dnstwist adapter — registered look-alikes of a domain (``examp1e.com``).

It makes up hundreds of misspellings and keeps the ones somebody registered. DNS only:
no look-alike site is opened. One that accepts mail (it has an MX record) can send and
receive phishing in the brand's name, so it ranks higher than a parked name.

dnstwist is a Python program: it is installed together with QYTrace, not downloaded by
``qytrace init``. It prints one JSON document, so the adapter is ``buffered``.
"""

from __future__ import annotations

import json
from typing import Any

from qytrace.pipeline.schemas import LookalikeDomain
from qytrace.plugin import BaseTool, ParseError, ToolContext, ToolPlugin, ToolRecord
from qytrace.tools.targets import hostname_of


class DnstwistTool(BaseTool):
    buffered = True

    target_prompt = "Your domain"

    def build_cmd(self, ctx: ToolContext) -> list[str]:
        if ctx.inputs or not ctx.target:
            raise ValueError("dnstwist takes one --target: the domain to protect.")
        return [str(self.binary), "--registered", "--format", "json", *self.static_flags(), hostname_of(ctx.target)]

    def parse_output(self, text: str) -> list[ToolRecord]:
        try:
            # It prints nothing at all when no name is registered, the domain itself included.
            rows = json.loads(text) if text.strip() else []
        except json.JSONDecodeError as exc:
            raise ParseError(f"[{self.name}] invalid JSON report: {exc}") from exc
        if not isinstance(rows, list):
            raise ParseError(f"[{self.name}] expected a JSON array report")
        rows = [row for row in rows if isinstance(row, dict) and row.get("domain") and _answers(row)]
        found = [row for row in rows if not _is_original(row)]
        if len(found) == len(rows):
            # The domain itself is always looked up too: without it no answer can be trusted.
            raise ParseError(f"[{self.name}] DNS has no answer for the domain itself: check its spelling and the network.")
        return [LookalikeDomain.of(self.name, row, lineno) for lineno, row in enumerate(found, start=1)]


def _answers(row: dict[str, Any]) -> bool:
    """True when DNS said something about the name; dnstwist writes ``!ServFail`` for no answer."""
    values = [value for key in ("dns_ns", "dns_a", "dns_aaaa", "dns_mx") for value in row.get(key) or []]
    return any(not str(value).startswith("!") for value in values)


def _is_original(row: dict[str, Any]) -> bool:
    return str(row.get("fuzzer") or "").startswith("*")


PLUGIN = ToolPlugin(contract=1, adapter=DnstwistTool, record=LookalikeDomain)
