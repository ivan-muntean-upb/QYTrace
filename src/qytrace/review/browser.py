"""Aggregate a browser's own HAR and optional issue annotations, without replay."""

from __future__ import annotations

import math
import re
from collections import Counter
from typing import Any

from .files import InputError

MAX_ENTRIES = 20_000
_SCHEME = re.compile(r"(https?|wss?):", re.IGNORECASE | re.ASCII)
POLICIES = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "CSP",
    "content-security-policy-report-only": "CSP (report only)",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
    "access-control-allow-origin": "CORS origin",
    "cross-origin-opener-policy": "COOP",
    "cross-origin-embedder-policy": "COEP",
    "cross-origin-resource-policy": "CORP",
}
EVENTS = {
    "cookie_blocked",
    "cors_error",
    "mixed_content",
    "certificate_error",
    "csp_violation",
    "permission_denied",
    "resource_blocked",
    "isolation_error",
}
PERMISSIONS = {"camera", "microphone", "geolocation", "notifications", "clipboard"}
COOKIE_FLAGS = {
    "secure",
    "httponly",
    "samesite",
    "domain",
    "path",
    "expires",
    "max-age",
    "partitioned",
}
RESOURCE_TYPES = {
    "document",
    "script",
    "stylesheet",
    "image",
    "font",
    "media",
    "xhr",
    "fetch",
    "websocket",
    "other",
}
TLS_NAMES = {"TLS 1.3", "TLS 1.2", "TLS 1.1", "TLS 1.0", "SSL 3.0"}
HTTP_NAMES = {"http/1.0", "http/1.1", "http/2", "http/2.0", "http/3", "h2", "h3"}


def _cookie_counts(value: str, counts: Counter[str]) -> None:
    seen: set[str] = set()
    for item in value.split(";")[1:]:
        key = item.partition("=")[0].strip().lower()
        if key in COOKIE_FLAGS:
            seen.add(key)
    counts.update(seen)


def _events(
    annotations: dict[str, Any] | None,
    statuses: list[int],
) -> tuple[dict[str, Any], list[str]]:
    """Refer to entries by 1-based position. Refuse orphaned references."""
    details: dict[str, Any] = {"annotations_supplied": annotations is not None}
    notes: list[str] = []
    if annotations is None:
        return details, notes
    issues = annotations.get("events", [])
    perms = annotations.get("permissions", {})
    if not isinstance(issues, list) or len(issues) > MAX_ENTRIES or not isinstance(perms, dict):
        raise InputError("Expected a list of events and a permissions object.")
    if any(
        k not in PERMISSIONS
        or not isinstance(v, str)
        or v not in ("allowed", "blocked", "prompt", "unknown")
        for k, v in perms.items()
    ):
        raise InputError("Unexpected permission or permission state.")
    counts: Counter[str] = Counter()
    unique: set[tuple[int, str]] = set()
    for item in issues:
        if not isinstance(item, dict):
            raise InputError("Each browser event must be an object.")
        n, kind = item.get("entry"), item.get("kind")
        if type(n) is not int or not 1 <= n <= len(statuses):
            raise InputError("Browser event refers to a missing entry. Entry numbers start at 1.")
        if not isinstance(kind, str) or kind not in EVENTS:
            raise InputError("Unknown event kind. See the browser events format.")
        if (n, kind) in unique:
            continue
        unique.add((n, kind))
        counts[kind] += 1
        status = statuses[n - 1]
        if len(notes) < 10:
            if kind == "cookie_blocked" and status in (401, 403):
                notes.append(
                    f"Entry {n}: HTTP {status} and a blocked cookie were reported together. "
                    "Check the browser's cookie explanation. Causation is unknown."
                )
            elif kind in {"cors_error", "resource_blocked", "certificate_error"} and status == 0:
                notes.append(f"Entry {n}: no HTTP response status recorded. Browser event: {kind}.")
    details.update(events=dict(counts), permissions=perms)
    return details, notes


def _timing_summary(samples: list[float]) -> dict[str, Any]:
    samples.sort()
    return {
        "timed_requests": len(samples),
        "mean_ms": round(sum(samples) / len(samples), 2) if samples else None,
        "p95_ms": round(samples[math.ceil(0.95 * len(samples)) - 1], 2) if samples else None,
    }


def review_har(har: dict[str, Any], annotations: dict[str, Any] | None = None) -> dict[str, Any]:
    """Strictly allow-list everything that can cross the boundary into a report."""
    log = har.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise InputError(f"Expected HAR log.entries with at most {MAX_ENTRIES} entries.")
    headers: Counter[str] = Counter()
    flags: Counter[str] = Counter()
    resources: Counter[str] = Counter()
    http: Counter[str] = Counter()
    tls: Counter[str] = Counter()
    schemes: Counter[str] = Counter()
    statuses: list[int] = []
    api_status: Counter[str] = Counter()
    samples: list[float] = []
    sizes: list[int] = []
    cookies = header_sets = 0

    for n, entry in enumerate(entries, start=1):
        err = InputError(f"Malformed HAR entry {n}.")
        if not isinstance(entry, dict):
            raise err
        request, response = entry.get("request"), entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            raise err
        url, status = request.get("url"), response.get("status")
        if (
            not isinstance(url, str)
            or type(status) is not int
            or not (status == 0 or 100 <= status <= 599)
        ):
            raise err
        statuses.append(status)
        # urlsplit caches its full input, which can include credentials and query tokens.
        match = _SCHEME.match(url)
        schemes[match[1].lower() if match else "other"] += 1
        resource = entry.get("_resourceType")
        kind = resource.lower() if isinstance(resource, str) else "unknown"
        resources[kind if kind in RESOURCE_TYPES else "unknown"] += 1
        if kind in ("xhr", "fetch"):
            api_status[str(status)] += 1
        elapsed = entry.get("time")
        if (
            isinstance(elapsed, (float, int))
            and not isinstance(elapsed, bool)
            and 0 <= elapsed <= 10**12
        ):
            samples.append(float(elapsed))
        size = response.get("bodySize")
        if type(size) is int and 0 <= size <= 10**15:
            sizes.append(size)
        version = response.get("httpVersion")
        if isinstance(version, str) and version.lower() in HTTP_NAMES:
            http[version.lower()] += 1
        security = response.get("_securityDetails", entry.get("_securityDetails"))
        protocol = security.get("protocol") if isinstance(security, dict) else None
        if isinstance(protocol, str) and protocol in TLS_NAMES:
            tls[protocol] += 1

        fields = response.get("headers")
        if fields is None:
            continue
        if not isinstance(fields, list):
            raise err
        header_sets += 1
        present: set[str] = set()
        for header in fields:
            if not isinstance(header, dict):
                raise err
            k, val = header.get("name"), header.get("value")
            if not isinstance(k, str) or not isinstance(val, str):
                raise err
            key = k.lower()
            if key in POLICIES:
                present.add(POLICIES[key])
            if key == "set-cookie":
                cookies += 1
                _cookie_counts(val, flags)
        headers.update(present)

    details, notes = _events(annotations, statuses)
    details["resources"] = dict(resources)
    if not cookies:
        notes.append("No Set-Cookie fields in the export. Cookie attributes are unknown.")
    if not tls:
        notes.append(
            "No TLS version metadata in this HAR. HTTPS by itself does not identify a TLS version."
        )
    if annotations is None:
        notes.append("Browser issues and permissions were not supplied.")
    return {
        "traffic": {
            "requests": len(statuses),
            "http_status": dict(Counter(map(str, statuses))),
            "no_http_status": statuses.count(0),
            "http_errors": sum(code >= 400 for code in statuses),
            "redirects": sum(code in (301, 302, 303, 307, 308) for code in statuses),
            "schemes": dict(schemes),
            "http_versions": dict(http),
            "tls_observations": dict(tls),
            "xhr_fetch_requests": sum(api_status.values()) if not resources["unknown"] else None,
            "known_xhr_fetch_status": dict(api_status),
            "known_response_body_bytes": sum(sizes) if sizes else None,
            "measured_bodies": len(sizes),
            **_timing_summary(samples),
        },
        "policies": {
            "responses_with_header_list": header_sets,
            "observed": dict(headers),
            "set_cookie_fields": cookies,
            "cookie_attributes": dict(flags),
        },
        "browser": details,
        "notes": notes,
    }
