"""Small, bounded inputs. This module never follows links from document contents."""

from __future__ import annotations

import json
import math
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from qytrace._files import read_regular


class InputError(ValueError):
    """Safe to show, even when the file contains confidential data."""


def read_file(path: Path, limit: int, kind: str) -> bytes:
    # On Windows a network share or device can masquerade as an ordinary path.
    if str(path).startswith(("\\\\", "//")):
        raise InputError("Use a local file, not a network or device path.")
    try:
        data = read_regular(path, limit)
    except OSError:
        raise InputError(f"Cannot read the {kind} file.") from None
    if len(data) > limit:
        raise InputError(f"The {kind} file exceeds {limit // 1024} KiB.")
    return data


def _unique(items: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(items)
    if len(items) != len(obj):
        raise ValueError("Duplicate key")
    return obj


def _invalid_constant(_: str) -> None:
    raise ValueError("Non-standard numeric constant")


def _finite(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("Non-finite number")
    return number


def parse_json(text: str) -> Any:
    return json.loads(
        text, object_pairs_hook=_unique, parse_constant=_invalid_constant, parse_float=_finite
    )


def read_object(path: Path, kind: str, mib: int = 1) -> dict[str, Any]:
    data = read_file(path, mib * 1024 * 1024, kind)
    try:
        obj = parse_json(data.decode("utf-8-sig"))
    except (ValueError, RecursionError):
        raise InputError(f"Invalid {kind} JSON. Use UTF-8 with unique keys.") from None
    if not isinstance(obj, dict):
        raise InputError(f"The {kind} must contain a JSON object.")
    return obj


def instant(value: str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    try:
        moment = datetime.fromisoformat(
            value.removesuffix("Z") + ("+00:00" if value.endswith("Z") else "")
        )
        if moment.tzinfo is not None:
            return moment.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        pass
    raise InputError("Specify a timestamp with timezone, e.g. 2026-01-15T12:00:00Z.")
