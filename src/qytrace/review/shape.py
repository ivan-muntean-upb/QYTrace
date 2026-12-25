"""Small bounded subset of JSON response shape checks. Never return body data."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from typing import Any

from .contract_data import resolve
from .files import InputError, parse_json

MAX_BODY = 512 * 1024
_TYPES = {"object", "array", "string", "boolean", "null", "number", "integer"}
_FIELDS = {
    "type",
    "properties",
    "required",
    "items",
    "nullable",
    "additionalProperties",
    "title",
    "description",
    "example",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "default",
    "format",
    "externalDocs",
    "xml",
    "enum",
}


def _type(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "boolean"
    if isinstance(value, str):
        return "string"
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    return "integer" if isinstance(value, int) or value.is_integer() else "number"


@dataclass
class Shapes:
    doc: dict[str, Any]
    remaining: int = 100_000

    def _spend(self, n: int) -> None:
        self.remaining -= n
        if self.remaining < 0:
            raise InputError("The response validation work limit was reached. Use a smaller HAR.")

    def check(self, schema: Any, value: Any, depth: int = 0) -> str:
        """One reason per response. Unknown schema features never count as a match."""
        if depth > 32:
            return "shape_depth_limit"
        schema = resolve(self.doc, schema, "schemas")
        if not isinstance(schema, dict):
            return "unsupported_schema"
        self._spend(1 + len(schema))
        if any(k not in _FIELDS and not k.startswith("x-") for k in schema):
            return "unsupported_schema"
        expected = schema.get("type")
        allowed = expected if isinstance(expected, list) else [expected]
        if "type" in schema:
            self._spend(len(allowed))
            if not allowed or any(not isinstance(t, str) or t not in _TYPES for t in allowed):
                raise InputError("Invalid type in the OpenAPI response schema.")
            actual = _type(value)
            nullable = self.doc["openapi"].startswith("3.0.") and schema.get("nullable") is True
            if (
                actual not in allowed
                and not (actual == "integer" and "number" in allowed)
                and not (value is None and nullable)
            ):
                return "wrong_json_type"
        if "enum" in schema:
            values = schema["enum"]
            if not isinstance(values, list) or not values:
                raise InputError("Invalid enum in the OpenAPI response schema.")
            self._spend(len(values))
            if any(isinstance(v, (dict, list)) for v in values):
                return "unsupported_schema"
            if not any(
                isinstance(v, bool) == isinstance(value, bool) and v == value for v in values
            ):
                return "value_outside_enum"
        if isinstance(value, dict):
            properties = schema.get("properties", {})
            required = schema.get("required", [])
            if not isinstance(properties, dict) or not isinstance(required, list):
                raise InputError("Invalid properties or required fields in the response schema.")
            self._spend(len(required) + len(value))
            for key in required:
                if not isinstance(key, str):
                    raise InputError("A required field name must be a string.")
                if key not in value:
                    prop = resolve(self.doc, properties.get(key), "schemas")
                    if isinstance(prop, dict) and prop.get("writeOnly") is True:
                        continue
                    return "missing_required_field"
            for key, child in value.items():
                rule = properties.get(key, schema.get("additionalProperties", True))
                if rule is True:
                    continue
                if rule is False:
                    return "unexpected_field"
                failure = self.check(rule, child, depth + 1)
                if failure:
                    return failure
        if isinstance(value, list) and "items" in schema:
            self._spend(len(value))
            for item in value:
                failure = self.check(schema["items"], item, depth + 1)
                if failure:
                    return failure
        return ""

    def body(self, schema: Any, content: dict[str, Any]) -> str:
        raw = content.get("text")
        if not isinstance(raw, str) or not raw:
            return "body_unavailable"
        if len(raw) > MAX_BODY:
            return "body_limit"
        encoding = content.get("encoding")
        try:
            if encoding == "base64":
                raw = base64.b64decode(raw, validate=True).decode("utf-8-sig")
            elif encoding is not None:
                return "unsupported_encoding"
            if len(raw.encode("utf-8")) > MAX_BODY:
                return "body_limit"
            value = parse_json(raw)
        except (ValueError, RecursionError, OverflowError):
            return "unreadable_json"
        return self.check(schema, value)
