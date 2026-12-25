"""Bounded local OpenAPI input. No imports, custom tags or reference fetching."""

from __future__ import annotations

import math
import re
from collections.abc import Hashable
from pathlib import Path
from typing import Any

import yaml
from yaml.events import AliasEvent
from yaml.nodes import MappingNode, Node

from .files import InputError, read_file, read_object

MAX_NODES = 50_000
MAX_DEPTH = 48


class _Loader(yaml.SafeLoader):
    depth = 0
    count = 0

    def compose_node(self, parent: Node | None, index: int) -> Node | None:
        self.count += 1
        self.depth += 1
        if self.count > MAX_NODES or self.depth > MAX_DEPTH or self.check_event(AliasEvent):
            raise ValueError
        node = super().compose_node(parent, index)
        self.depth -= 1
        return node

    def construct_mapping(self, node: MappingNode, deep: bool = False) -> dict[Hashable, Any]:
        result: dict[Hashable, Any] = {}
        for key, value in self.construct_pairs(node, deep=deep):
            if type(key) is int and 100 <= key <= 599:
                key = str(key)
            if not isinstance(key, str) or key in result:
                raise ValueError
            result[key] = value
        return result


def _check_data(document: dict[str, Any]) -> None:
    stack: list[tuple[Any, int]] = [(document, 1)]
    count = 0
    while stack:
        item, depth = stack.pop()
        count += 1
        if count > MAX_NODES or depth > MAX_DEPTH:
            raise InputError("OpenAPI document exceeds the complexity limit.")
        if isinstance(item, dict):
            for key, value in item.items():
                if len(key) > 2048:
                    raise InputError("OpenAPI field name is too long.")
                if key in {"$ref", "$dynamicRef", "$recursiveRef"} and (
                    not isinstance(value, str) or not value.startswith("#/")
                ):
                    raise InputError("Only references inside the same OpenAPI file are allowed.")
                stack.append((value, depth + 1))
        elif isinstance(item, list):
            stack.extend((v, depth + 1) for v in item)
        elif item is not None and (
            not isinstance(item, (bool, int, float, str))
            or (isinstance(item, float) and not math.isfinite(item))
        ):
            raise InputError("Use JSON-compatible values in the OpenAPI file.")


def read_contract(path: Path) -> dict[str, Any]:
    if path.suffix.lower() in {".yaml", ".yml"}:
        try:
            text = read_file(path, 2 * 1024**2, "OpenAPI").decode("utf-8-sig")
            loaded = yaml.load(text, Loader=_Loader)
        except InputError:
            raise
        except (ValueError, RecursionError, OverflowError, TypeError, LookupError, yaml.YAMLError):
            raise InputError("Invalid OpenAPI YAML. Use unique keys and no aliases.") from None
        if not isinstance(loaded, dict):
            raise InputError("The OpenAPI document must be an object.")
        doc: dict[str, Any] = loaded
    else:
        doc = read_object(path, "OpenAPI", 2)
    _check_data(doc)
    version = doc.get("openapi")
    if not isinstance(version, str) or not re.fullmatch(r"3\.[01]\.[0-9]+", version):
        raise InputError("Provide an OpenAPI 3.0 or 3.1 file.")
    if not isinstance(doc.get("paths"), dict) or not doc["paths"]:
        raise InputError("Expected a non-empty OpenAPI paths object.")
    return doc


def resolve(doc: dict[str, Any], value: Any, section: str) -> Any:
    """Resolve local component aliases only. Reject loops and unsupported ref siblings."""
    for _ in range(16):
        if not isinstance(value, dict) or "$ref" not in value:
            return value
        ref = value["$ref"]
        prefix = f"#/components/{section}/"
        if not isinstance(ref, str) or not ref.startswith(prefix) or len(ref) > 512:
            raise InputError("Only local OpenAPI component references are supported.")
        if set(value) - {"$ref", "description", "summary"}:
            raise InputError("Reference siblings with additional constraints are unsupported.")
        key = ref[len(prefix) :]
        if not re.fullmatch(r"[a-zA-Z0-9._-]+", key):
            raise InputError("Invalid OpenAPI component reference.")
        try:
            value = doc["components"][section][key]
        except (KeyError, TypeError):
            raise InputError("An OpenAPI component reference could not be resolved.") from None
    raise InputError("OpenAPI reference chain is cyclic or too long.")
