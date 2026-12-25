"""Check responses for operations described by a local contract. No request generation."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from .contract_data import resolve
from .files import InputError
from .shape import Shapes

_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}
_MISMATCHES = {
    "unexpected_status",
    "unexpected_media_type",
    "wrong_json_type",
    "missing_required_field",
    "unexpected_field",
    "value_outside_enum",
}
_ADDRESS = re.compile(
    r"(https?)://([a-z0-9._-]+|\[[0-9a-f:.]+\])(?::([0-9]{1,5}))?(/[^?#]*)?",
    re.ASCII | re.I,
)
_JSON = re.compile(r"application/(?:[a-z0-9!#$&^_.+-]+\+)?json")
_MEDIA = re.compile(r"(?:[a-z0-9!#$&^_.+-]+|\*)/(?:[a-z0-9!#$&^_.+-]+|\*)")
_MAX_EXAMPLES = 20

# Store an opaque operation number and its documented responses. Neither URLs nor
# arbitrary field names from either input may be returned by this module.
Operations = dict[str, tuple[int, dict[str, Any]]]
Template = tuple[str | None, ...]


def _address(url: str) -> tuple[str, str] | None:
    # Parse only the prefix we need. Userinfo is excluded, as are URL parser caches.
    location = url.partition("?")[0].partition("#")[0]
    if len(location) > 8192 or "\\" in location or any(c.isspace() for c in location):
        return None
    match = _ADDRESS.fullmatch(location)
    if not match:
        return None
    scheme, host, port, path = match.groups()
    scheme = scheme.lower()
    number = int(port) if port else (443 if scheme == "https" else 80)
    if not 1 <= number <= 65535:
        return None
    return f"{scheme}://{host.lower()}:{number}", path or "/"


def _bases(doc: dict[str, Any], entries: list[dict[str, Any]]) -> tuple[set[tuple[str, str]], bool]:
    servers = doc.get("servers", [])
    if not isinstance(servers, list) or len(servers) > 16:
        raise InputError("Expected at most 16 OpenAPI servers.")
    bases: set[tuple[str, str]] = set()
    inferred = False
    for item in servers or [{"url": "/"}]:
        url = item.get("url") if isinstance(item, dict) else None
        if not isinstance(url, str) or any(c in url for c in "?#{}\\") or len(url) > 2048:
            raise InputError("Use literal server URLs or root-relative server paths.")
        if url.startswith("/") and not url.startswith("//"):
            origins = {a[0] for e in entries if (a := _address(e["request"]["url"]))}
            if len(origins) != 1:
                raise InputError(
                    "For mixed or unknown origins, declare an absolute OpenAPI server."
                )
            inferred = True
            bases.add((origins.pop(), url.rstrip("/")))
        else:
            address = _address(url)
            if not address:
                raise InputError("Expected a literal HTTP(S) server URL in the contract.")
            bases.add((address[0], address[1].rstrip("/")))
    return bases, inferred


@dataclass
class _Routes:
    exact: dict[tuple[str, str], Operations] = field(default_factory=dict)
    templates: dict[tuple[str, int], dict[Template, Operations]] = field(default_factory=dict)
    remaining: int = 2_000_000

    def add(self, origin: str, path: str, operations: Operations) -> None:
        parts = path.split("/")
        if len(parts) > 64:
            raise InputError("OpenAPI path has too many segments.")
        if "{" in path or "}" in path:
            pattern: list[str | None] = []
            for part in parts:
                if re.fullmatch(r"\{[^{}]+\}", part):
                    pattern.append(None)
                elif "{" in part or "}" in part:
                    raise InputError("Use one whole path segment per OpenAPI placeholder.")
                else:
                    pattern.append(part)
            candidates = self.templates.setdefault((origin, len(parts)), {})
            if tuple(pattern) in candidates:
                raise InputError("Duplicate OpenAPI path template.")
            candidates[tuple(pattern)] = operations
        else:
            if (origin, path) in self.exact:
                raise InputError("Duplicate OpenAPI path.")
            self.exact[origin, path] = operations

    def find(self, origin: str, path: str) -> Operations | None:
        exact = self.exact.get((origin, path))
        if exact is not None:
            return exact
        parts = path.split("/")
        candidates = self.templates.get((origin, len(parts)), {})
        self.remaining -= len(parts) * len(candidates)
        if self.remaining < 0:
            raise InputError("Path comparison limit reached. Use a smaller contract or recording.")
        result = None
        for pattern, methods in candidates.items():
            if all(
                (actual != "" if expected is None else actual == expected)
                for expected, actual in zip(pattern, parts, strict=True)
            ):
                if result is not None:
                    return None  # overlapping templates cannot be attributed reliably
                result = methods
        return result


def _index(doc: dict[str, Any], bases: set[tuple[str, str]]) -> tuple[_Routes, int]:
    routes = _Routes()
    count = 0
    if len(doc["paths"]) > 2048:
        raise InputError("OpenAPI files are limited to 2048 paths.")
    for path, obj in doc["paths"].items():
        if path.startswith("x-"):
            continue
        if not path.startswith("/") or len(path) > 2048 or any(c in path for c in "?#\\"):
            raise InputError("Expected a literal OpenAPI path starting with a slash.")
        item = resolve(doc, obj, "pathItems")
        if not isinstance(item, dict) or len(item) > 128 or "servers" in item:
            raise InputError("Use root-level servers and plain OpenAPI path items.")
        operations: Operations = {}
        for verb in sorted(_METHODS.intersection(item)):
            operation = item[verb]
            if not isinstance(operation, dict) or "servers" in operation:
                raise InputError("Use root-level servers and plain OpenAPI operations.")
            responses = operation.get("responses")
            if not isinstance(responses, dict) or not responses or len(responses) > 512:
                raise InputError("Every operation needs a responses object.")
            if not any(re.fullmatch(r"[1-5](?:[0-9]{2}|XX)|default", k) for k in responses):
                raise InputError("No supported response code in an operation.")
            count += 1
            if count > 2048:
                raise InputError("OpenAPI files are limited to 2048 operations.")
            operations[verb] = (count, responses)
        for origin, base in bases:
            routes.add(origin, base + path, operations)
    if not count:
        raise InputError("The OpenAPI document contains no operations to check.")
    return routes, count


def _media_type(response: dict[str, Any], content: dict[str, Any]) -> str | None:
    headers = response.get("headers") or []
    media = {
        h["value"].partition(";")[0].strip().lower()
        for h in headers
        if h["name"].lower() == "content-type"
    }
    fallback = content.get("mimeType")
    if not media and isinstance(fallback, str):
        media.add(fallback.partition(";")[0].strip().lower())
    if len(media) != 1:
        return None
    actual = media.pop()
    return actual if "*" not in actual and _MEDIA.fullmatch(actual) else None


def _response(shapes: Shapes, verb: str, rules: dict[str, Any], response: dict[str, Any]) -> str:
    status = response["status"]
    if status == 0:
        return "status_unavailable"
    for key in (str(status), f"{status // 100}XX", "default"):
        if key in rules:
            rule = resolve(shapes.doc, rules[key], "responses")
            break
    else:
        return "unexpected_status"
    if not isinstance(rule, dict):
        raise InputError("Invalid OpenAPI response object.")
    declared = rule.get("content", {})
    if not isinstance(declared, dict) or len(declared) > 64:
        raise InputError("Expected at most 64 response media types.")
    if not declared or verb == "head" or status < 200 or status in {204, 205, 304}:
        return ""
    content = response.get("content")
    if not isinstance(content, dict):
        content = {}
    actual = _media_type(response, content)
    if not actual:
        return "media_type_unavailable"
    if any(len(k) > 256 for k in declared):
        return "unsupported_media_rule"
    choices = {k.lower(): v for k, v in declared.items()}
    if len(choices) != len(declared) or any(not _MEDIA.fullmatch(k) for k in choices):
        return "unsupported_media_rule"
    for media in (actual, actual.partition("/")[0] + "/*", "*/*"):
        if media in choices:
            item = choices[media]
            break
    else:
        return "unexpected_media_type"
    if not isinstance(item, dict):
        raise InputError("Invalid OpenAPI media type object.")
    if "schema" not in item:
        return ""
    if not _JSON.fullmatch(actual):
        return "unsupported_body_type"
    return shapes.body(item["schema"], content)


def check_contract(doc: dict[str, Any], entries: list[dict[str, Any]]) -> dict[str, Any]:
    """Accept HAR entries only after review_har has validated their structure."""
    bases, inferred = _bases(doc, entries)
    index, declared = _index(doc, bases)
    shapes = Shapes(doc)
    seen: set[int] = set()
    reasons: Counter[str] = Counter()
    examples: list[dict[str, Any]] = []
    matched = mismatches = incomplete = 0
    for n, entry in enumerate(entries, start=1):
        request = entry["request"]
        address, method = _address(request["url"]), request.get("method")
        if not address or not isinstance(method, str):
            continue
        verb = method.lower()
        operations = index.find(*address)
        if not operations or verb not in operations:
            continue
        operation_id, rules = operations[verb]
        matched += 1
        seen.add(operation_id)
        reason = _response(shapes, verb, rules, entry["response"])
        if not reason:
            continue
        reasons[reason] += 1
        if reason in _MISMATCHES:
            mismatches += 1
        else:
            incomplete += 1
        if len(examples) < _MAX_EXAMPLES:
            examples.append(
                {
                    "entry": n,
                    "reason": reason,
                    "status": entry["response"]["status"],
                    "outcome": "mismatch" if reason in _MISMATCHES else "incomplete",
                }
            )
    return {
        "inferred_origin": inferred,
        "declared_operations": declared,
        "observed_operations": len(seen),
        "matched_entries": matched,
        "skipped": len(entries) - matched,
        "consistent": matched - mismatches - incomplete,
        "mismatches": mismatches,
        "incomplete": incomplete,
        "reasons": dict(reasons),
        "examples": examples,
    }
