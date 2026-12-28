"""Compare two accounts' own recordings to find where one can reach the other's data.

This is the offline half of an authorisation (IDOR / BOLA) test you run on a site you may
test. You register two ordinary accounts yourself, record each one's browser session as a
HAR, and this module compares the two files. It reports two things:

* **Same object, both accounts.** The same concrete resource (``/api/orders/9981``) that
  returned a success to *both* sessions. For a site that keeps accounts apart, each account
  should only reach its own objects, so an overlap is worth a look — it may be a shared or
  public resource, or it may be broken access control.
* **Leaked markers.** If you tell it each account's own private identifiers (its e-mail, its
  user id, a note only it should see), it reports where one account's session *received* the
  other's marker in a response — the clearest sign one account saw the other's data.

Nothing here touches the network: no request is replayed, the two HARs are read and compared
and that is all. And like the rest of :mod:`qytrace.review`, no raw value crosses into the
report — not an id, a marker, a URL with an id in it, a body or a header. The report carries
only method, a path *template* with ids blanked to ``{id}``, status codes, entry numbers and
counts, so it is safe to keep beside the recordings and to share.
"""

from __future__ import annotations

import base64
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from .browser import MAX_ENTRIES
from .files import InputError

__all__ = ["compare_access", "read_markers"]

#: How much of one entry's text is scanned for a marker.
_MAX_SCAN = 512 * 1024
#: Markers shorter than this match too much to be useful.
_MIN_MARKER = 4
_MAX_MARKERS = 200
#: How many rows each list in the report holds; the counts above them are complete.
_MAX_ROWS = 50

#: A path segment or value that names one object: a number, a UUID, a long hex id or a
#: long token with a digit in it. ``v1`` / ``v2`` (a version) is left alone on purpose.
_NUMBER = re.compile(r"\d+")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.I)
_HEX = re.compile(r"[0-9a-f]{12,}", re.I)
_TOKEN = re.compile(r"[A-Za-z0-9_-]{16,}")


def _is_id(value: str) -> bool:
    if _NUMBER.fullmatch(value) or _UUID.fullmatch(value) or _HEX.fullmatch(value):
        return True
    return bool(_TOKEN.fullmatch(value) and any(ch.isdigit() for ch in value))


@dataclass
class _Request:
    """One entry, reduced to what the comparison needs. The raw request/response stay
    referenced for the marker scan; no text is copied until then."""

    n: int
    method: str
    host: str
    template: str
    concrete: str
    status: int
    has_id: bool
    request: dict[str, Any]
    response: dict[str, Any]


@dataclass
class _Profile:
    label: str
    requests: list[_Request] = field(default_factory=list)
    endpoints: set[str] = field(default_factory=set)
    #: (method, host, template) -> concrete object -> the first 2xx entry that reached it.
    objects: dict[str, dict[str, int]] = field(default_factory=dict)


def read_markers(obj: dict[str, Any], label: str) -> list[str]:
    """The ``{"markers": [...]}`` list from a marker file, checked. Each is one account's own
    private string (e-mail, id, a secret value); the values never reach the report."""
    raw = obj.get("markers")
    if not isinstance(raw, list) or not raw:
        raise InputError(f"The {label} file must hold a non-empty \"markers\" list.")
    if len(raw) > _MAX_MARKERS:
        raise InputError(f"Too many {label} markers (at most {_MAX_MARKERS}).")
    out: list[str] = []
    for item in raw:
        if not isinstance(item, str):
            raise InputError(f"Each {label} marker must be a string.")
        text = item.strip()
        if len(text) < _MIN_MARKER:
            raise InputError(f"Each {label} marker must be at least {_MIN_MARKER} characters.")
        out.append(text.lower())
    return list(dict.fromkeys(out))


def _entries(har: dict[str, Any], label: str) -> list[dict[str, Any]]:
    log = har.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise InputError(f"Expected the {label} HAR's log.entries with at most {MAX_ENTRIES} entries.")
    return entries


def _template_and_object(method: str, url: str) -> tuple[str, str, bool]:
    """``(template, concrete, has_id)``: the endpoint with ids blanked, an internal key for
    the exact object, and whether the address carries an id at all."""
    parts = urlsplit(url)
    host = parts.netloc.split("@")[-1].lower()  # drop any user:pass@ before the host
    segments = parts.path.split("/")
    template_path = "/".join("{id}" if seg and _is_id(seg) else seg for seg in segments)
    query = parse_qsl(parts.query, keep_blank_values=True)
    names = sorted({name for name, _ in query})
    id_query = sorted(f"{name}={value}" for name, value in query if _is_id(value))
    has_id = template_path != parts.path or bool(id_query)
    suffix = f"?{','.join(names)}" if names else ""
    template = f"{method} {host}{template_path}{suffix}"
    concrete = f"{method} {host}{parts.path}" + (f"?{';'.join(id_query)}" if id_query else "")
    return template, concrete, has_id


def _profile(har: dict[str, Any], label: str) -> _Profile:
    profile = _Profile(label=label)
    for n, entry in enumerate(_entries(har, label), start=1):
        if not isinstance(entry, dict):
            raise InputError(f"Malformed {label} HAR entry {n}.")
        request, response = entry.get("request"), entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            raise InputError(f"Malformed {label} HAR entry {n}.")
        url, status = request.get("url"), response.get("status")
        method = request.get("method")
        if not isinstance(url, str) or not isinstance(method, str) or type(status) is not int:
            raise InputError(f"Malformed {label} HAR entry {n}.")
        template, concrete, has_id = _template_and_object(method.upper(), url)
        profile.endpoints.add(template)
        item = _Request(n, method.upper(), _host_of(url), template, concrete, status, has_id, request, response)
        profile.requests.append(item)
        if has_id and 200 <= status < 300:
            profile.objects.setdefault(template, {}).setdefault(concrete, n)
    return profile


def _host_of(url: str) -> str:
    return urlsplit(url).netloc.split("@")[-1].lower()


def _shared_objects(a: _Profile, b: _Profile) -> tuple[list[dict[str, Any]], int]:
    """Objects (exact method+path) that returned 2xx to both accounts, grouped by endpoint."""
    rows: list[dict[str, Any]] = []
    total = 0
    for template in sorted(a.objects.keys() & b.objects.keys()):
        shared = a.objects[template].keys() & b.objects[template].keys()
        if not shared:
            continue
        total += len(shared)
        example = min(shared, key=lambda concrete: a.objects[template][concrete])
        if len(rows) < _MAX_ROWS:
            rows.append(
                {
                    "endpoint": template,
                    "objects": len(shared),
                    "example_entry_a": a.objects[template][example],
                    "example_entry_b": b.objects[template][example],
                }
            )
    return rows, total


def _blob(fields: dict[str, Any], *keys: str) -> str:
    """The lower-cased text of the named parts of a request/response, bounded."""
    out: list[str] = []
    for key in keys:
        value = fields.get(key)
        if isinstance(value, str):
            out.append(value)
        elif isinstance(value, dict):  # postData / content
            text = value.get("text")
            if isinstance(text, str):
                if value.get("encoding") == "base64":
                    try:
                        text = base64.b64decode(text, validate=True).decode("utf-8", "replace")
                    except ValueError:
                        pass
                out.append(text[:_MAX_SCAN])
        elif isinstance(value, list):  # headers
            out += [f"{h.get('name')}:{h.get('value')}" for h in value if isinstance(h, dict)]
    return "\n".join(out)[:_MAX_SCAN].lower()


def _marker_findings(session: _Profile, markers: list[str], mine: str, theirs: str) -> list[dict[str, Any]]:
    """Where ``session`` carries one of ``markers`` — the *other* account's private strings.
    A marker in a response is the other account's data arriving; in a request only, the
    session merely referenced it (what a tester does on purpose when probing)."""
    findings: list[dict[str, Any]] = []
    for item in session.requests:
        response = _blob(item.response, "content", "headers", "statusText")
        request = _blob(item.request, "url", "postData", "headers")
        hit_response = [i for i, marker in enumerate(markers, 1) if marker in response]
        hit_request = [i for i, marker in enumerate(markers, 1) if marker in request]
        if not hit_response and not hit_request:
            continue
        received = bool(hit_response)
        findings.append(
            {
                "direction": f"{mine} received {theirs}'s data" if received else f"{mine}'s session referenced {theirs}",
                "severity": "high" if received else "info",
                "where": "response" if received else "request",
                "endpoint": item.template,
                "status": item.status,
                "entry": item.n,
                "markers": [f"{theirs}#{i}" for i in (hit_response or hit_request)][:8],
            }
        )
        if len(findings) >= _MAX_ROWS:
            break
    return findings


def compare_access(
    har_a: dict[str, Any],
    har_b: dict[str, Any],
    *,
    markers_a: list[str] | None = None,
    markers_b: list[str] | None = None,
) -> dict[str, Any]:
    """Compare account A's and account B's recordings. ``markers_a`` / ``markers_b`` are each
    account's *own* private strings; the report names only where the other account's markers
    turned up, never the strings themselves."""
    a, b = _profile(har_a, "account A"), _profile(har_b, "account B")
    shared_rows, shared_total = _shared_objects(a, b)
    findings: list[dict[str, Any]] = []
    if markers_b:  # B's own strings, looked for in A's session
        findings += _marker_findings(a, markers_b, "Account A", "account B")
    if markers_a:
        findings += _marker_findings(b, markers_a, "Account B", "account A")
    findings.sort(key=lambda f: (f["severity"] != "high", f["entry"]))
    leaks = sum(1 for f in findings if f["severity"] == "high")
    return {
        "accounts": {
            "a": {"entries": len(a.requests), "endpoints": len(a.endpoints)},
            "b": {"entries": len(b.requests), "endpoints": len(b.endpoints)},
        },
        "shared_endpoints": len(a.endpoints & b.endpoints),
        "shared_object_count": shared_total,
        "shared_objects": shared_rows,
        "markers_supplied": bool(markers_a or markers_b),
        "leaked_to_other_account": leaks,
        "marker_findings": findings[:_MAX_ROWS],
        "status_counts": {
            "a": dict(Counter(str(r.status) for r in a.requests)),
            "b": dict(Counter(str(r.status) for r in b.requests)),
        },
    }
