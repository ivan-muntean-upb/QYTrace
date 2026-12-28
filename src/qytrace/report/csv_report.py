"""Render a saved ``report.json`` payload as CSV — a flat table of every record.

For triage in a spreadsheet; tool-agnostic (every column is read with ``.get``),
so a new record type needs no change here. Consumed by ``qytrace export --csv``.
"""

from __future__ import annotations

import csv
import io
import unicodedata
from typing import Any

from qytrace.pipeline.schemas import as_mapping, finding_name

__all__ = ["to_csv", "COLUMNS"]

COLUMNS = ["tool", "kind", "severity", "target", "detail", "muted"]


def _row(record: dict[str, Any]) -> dict[str, str]:
    info = as_mapping(record.get("info"))
    severity = info.get("severity") or record.get("severity") or ""
    detail = finding_name(str(info.get("name") or ""), record.get("matcher_name")) or record.get("description") or record.get("title") or ""
    return {
        "tool": str(record.get("tool") or ""),
        "kind": str(record.get("kind") or ""),
        "severity": str(severity),
        "target": str(record.get("target") or ""),
        "detail": str(detail),
        "muted": "true" if record.get("muted") else "false",
    }


def _cell(value: str) -> str:
    """Keep spreadsheet formula prefixes in quoted text cells, including after padding."""
    for ch in value:
        if ch.isspace() or unicodedata.category(ch) in {"Cf", "Cc"}:
            continue
        if ch in "=+-@＝＋－＠":
            return "\t" + value
        break
    if value.startswith(("\t", "\r", "\n")):
        return "'" + value
    return value


def to_csv(payload: dict[str, Any]) -> str:
    """CSV text (header + one row per record) for a saved report payload."""
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS)
    quoted = csv.DictWriter(buffer, fieldnames=COLUMNS, quoting=csv.QUOTE_ALL)
    writer.writeheader()
    for record in payload.get("records") or []:
        raw = _row(record)
        row = {key: _cell(value) for key, value in raw.items()}
        (quoted if row != raw else writer).writerow(row)
    return buffer.getvalue()
