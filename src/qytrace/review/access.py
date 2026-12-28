"""Compare two accounts' own recordings to find where one can reach the other's data.

This is the offline half of an authorisation (IDOR / BOLA) test you run on a site you may
test. You register two ordinary accounts yourself, record each one's browser session as a
HAR, and this module compares the two files. It reports two things:

* **Same object, both accounts.** The same concrete resource (``/api/orders/9981``) that
  answered *both* sessions with a success. It may be public, or it may be broken access
  control: the recordings cannot tell which.
* **Markers of the other account.** Given each account's own private strings (its e-mail,
  its user id, a note only it should see), it reports where one session *received* the
  other's marker, and where it asked for one and was answered.

Nothing here touches the network: no request is replayed. And like the rest of
:mod:`qytrace.review`, no id, marker, header or body crosses into the report. An endpoint is
shown as its method, host and path with every segment that looks like a value blanked. A plain
word in a path cannot be told from a user name, so it is shown unless it is one of the markers.
"""

from __future__ import annotations

import base64
import html
import re
import unicodedata
from collections import Counter
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, unquote, unquote_plus

from .browser import MAX_ENTRIES
from .files import InputError

__all__ = ["compare_access", "read_markers"]

#: Markers shorter than this match too much to be useful.
_MIN_MARKER = 4
_MAX_MARKERS = 200
#: How many rows each list in the report holds; the counts beside them are complete.
_MAX_ROWS = 50

# urllib's own splitter caches its input, which can hold credentials and tokens.
_URL = re.compile(r"(?:https?|wss?)://([^/?#]*)([^?#]*)(?:\?([^#]*))?", re.I | re.ASCII)
_HOST = re.compile(r"[a-z0-9_.:\[\]-]+", re.ASCII)
_METHODS = {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}

_VERSION = re.compile(r"v\d{1,3}(?:[._]\d{1,3})*", re.I | re.ASCII)
_EXTENSION = re.compile(r"\.[a-z][a-z0-9]{0,4}$", re.I | re.ASCII)
_HEX = re.compile(r"[0-9a-f]{12,}", re.I | re.ASCII)
_WORD = re.compile(r"[a-z]{1,24}(?:[-_.][a-z]{1,24})*", re.I | re.ASCII)
#: Query parameters that name an object. ``page=2`` or ``limit=20`` does not.
_ID_NAME = re.compile(
    r"(?:id|uid|uuid|guid|user|account|order|customer|invoice|document|doc|file|profile|member|owner"
    r"|email)s?|.*[_.-]ids?|.*(?:user|account|order|customer|invoice|document|doc|file|item)ids?",
    re.I | re.ASCII,
)
_CAMEL_ID = re.compile(r".*[a-z0-9]I[dD]s?", re.ASCII)
#: These name the application, not something an account owns.
_APP_NAMES = {"client_id", "clientid", "app_id", "appid"}

_ESCAPE = re.compile(r"\\(?:u([0-9a-f]{4})|x([0-9a-f]{2})|(.))", re.I | re.S | re.ASCII)
_CONTROL = {"n": "\n", "r": "\r", "t": "\t", "b": " ", "f": " "}
#: Types nobody keeps private text in, so a missing body there says nothing.
_MEDIA = ("image/", "font/", "audio/", "video/", "text/css")


def _fold(text: str) -> str:
    return unicodedata.normalize("NFC", text).casefold()


def _unescape(text: str) -> str:
    """Undo JSON / JavaScript escapes: many servers write every non-ASCII letter as one."""

    def one(match: re.Match[str]) -> str:
        code = match[1] or match[2]
        return chr(int(code, 16)) if code else _CONTROL.get(match[3], match[3])

    # An emoji is written as two escapes; joined, they are one character again.
    plain = _ESCAPE.sub(one, text)
    return plain.encode("utf-16", "surrogatepass").decode("utf-16", "replace")


def _readings(text: str) -> list[str]:
    """``text`` as recorded, and with the wrappings a value travels in taken off."""
    out = [text]
    if "&" in text:
        out.append(html.unescape(out[-1]))
    for _ in range(2):  # JSON is often carried inside JSON
        if "\\" in out[-1]:
            out.append(_unescape(out[-1]))
    if "%" in out[-1] or "+" in out[-1]:
        out.append(unquote_plus(out[-1]))
    return [_fold(item) for item in dict.fromkeys(out)]


class _Markers:
    """One account's private strings, found as whole values: ``5000`` is not in ``150001``."""

    def __init__(self, values: list[str]) -> None:
        self._items = [(text, self._whole(text)) for text in map(_fold, values)]

    @staticmethod
    def _whole(text: str) -> re.Pattern[str]:
        before = r"(?<![^\W_])" if text[:1].isalnum() else ""
        after = r"(?![^\W_])" if text[-1:].isalnum() else ""
        if text.isdecimal():  # nor in 0.5000 or 5000.75
            before, after = before + r"(?<!\d\.)", after + r"(?!\.\d)"
        return re.compile(before + re.escape(text) + after)

    def __bool__(self) -> bool:
        return bool(self._items)

    def found(self, text: str) -> set[int]:
        """Positions (from 1, in the order given) of the markers that ``text`` holds."""
        readings = _readings(text)
        return {
            n
            for n, (marker, whole) in enumerate(self._items, 1)
            # The plain search is much the faster, and nearly always answers no.
            if any(marker in reading and whole.search(reading) for reading in readings)
        }

    def inside(self, text: str) -> bool:
        """Whether ``text`` holds a marker at all, even as part of a longer word: enough to
        keep it out of the report, though not to call it a finding."""
        readings = _readings(text)
        return any(marker in reading for marker, _ in self._items for reading in readings)

    def overlaps(self, other: _Markers) -> bool:
        return any(other.found(text) for text, _ in self._items)


def read_markers(obj: dict[str, Any], label: str) -> list[str]:
    """The ``{"markers": [...]}`` list from a marker file, checked and in its own order."""
    raw = obj.get("markers")
    if not isinstance(raw, list) or not raw:
        raise InputError(f'The {label} marker file must hold a non-empty "markers" list.')
    if len(raw) > _MAX_MARKERS:
        raise InputError(f"Too many {label} markers (at most {_MAX_MARKERS}).")
    out: list[str] = []
    for n, item in enumerate(raw, 1):
        if not isinstance(item, str):
            raise InputError(f"Marker {n} of {label} must be a string.")
        if len(item.strip()) < _MIN_MARKER:
            raise InputError(f"Marker {n} of {label} must be at least {_MIN_MARKER} characters.")
        out.append(item.strip())
    return out


@dataclass
class _Request:
    n: int
    method: str
    status: int
    endpoint: str
    request: dict[str, Any]
    response: dict[str, Any]

    @property
    def answered(self) -> bool:
        # 304: the server agreed that the copy the browser holds may be used.
        return 200 <= self.status < 300 or self.status == 304


@dataclass
class _Session:
    requests: list[_Request] = field(default_factory=list)
    #: The exact object (never reported) -> the first entry that was answered with it.
    objects: dict[tuple[Any, ...], _Request] = field(default_factory=dict)

    @property
    def endpoints(self) -> set[str]:
        return {item.endpoint for item in self.requests}


def _is_id(value: str, markers: list[_Markers]) -> bool:
    """Whether a path segment or parameter value names one object."""
    if "@" in value or any(known.found(value) for known in markers):
        return True
    if _VERSION.fullmatch(value):
        return False
    stem = _EXTENSION.sub("", value)
    digits = sum(ch.isdigit() for ch in stem)
    if stem.isdecimal() or _HEX.fullmatch(stem.replace("-", "")):
        return True
    # ORD-1234, invoice_2024_17, dQw4w9WgXcQ; but not oauth2, i18n or step-2.
    return digits >= 3 or (digits > 0 and len(stem) >= 8 and stem.isalnum())


def _segment(value: str, markers: list[_Markers]) -> str:
    if not value:
        return ""
    if _is_id(value, markers):
        return "{id}"
    plain = _VERSION.fullmatch(value) or _WORD.fullmatch(value)
    return value if plain and not any(known.inside(value) for known in markers) else "{...}"


def _host(value: str, markers: list[_Markers]) -> str:
    if not _HOST.fullmatch(value):
        return "{host}"
    if not any(known.inside(value) for known in markers):
        return value
    labels = [
        "{id}" if any(known.inside(label) for known in markers) else label
        for label in value.split(".")
    ]
    return ".".join(labels) if "{id}" in labels else "{host}"


def _locate(method: str, url: str, markers: list[_Markers]) -> tuple[str, tuple[Any, ...] | None]:
    """The endpoint fit to print, and an internal key for the exact object, if it names one."""
    shown = method if method in _METHODS else "OTHER"
    match = _URL.match(url)
    if not match:
        return f"{shown} (not a web address)", None
    every = markers
    # Nearly every address holds no marker. Ask once here, not again for each of its parts.
    markers = [known for known in every if known.inside(url) or known.inside(unquote(url))]
    host = match[1].rpartition("@")[2].lower()  # without any user:password@
    segments = [unquote(part) for part in match[2].rstrip("/").split("/")]
    # Only parameters that name an object count. Two visits to the same order may still
    # differ in a cache-buster or a campaign tag.
    named = sorted(
        (name, value)
        for name, value in parse_qsl(match[3] or "", keep_blank_values=True)
        if _is_id(value, markers)
        and name.lower() not in _APP_NAMES
        and (
            _ID_NAME.fullmatch(name)
            or _CAMEL_ID.fullmatch(name)
            or any(known.found(value) for known in markers)
        )
    )
    path = "/".join(_segment(part, markers) for part in segments) or "/"
    names = [
        name if _segment(name, markers) == name else "{...}"
        for name in dict.fromkeys(name for name, _ in named)
    ]
    query = "?" + "&".join(f"{name}={{id}}" for name in names) if names else ""
    endpoint = f"{shown} {_host(host, markers)}{path}{query}"
    if any(known.inside(endpoint) for known in every):  # one that spans several segments
        endpoint = f"{shown} (address hidden: it holds a marker)"
    if not named and not any(_is_id(part, markers) for part in segments):
        return endpoint, None
    return endpoint, (method, host, tuple(segments), tuple(named))


def _is_code(entry: dict[str, Any], response: dict[str, Any]) -> bool:
    """Scripts, styles and fonts: everyone gets the same, whatever number is in the name."""
    content = response.get("content")
    mime = content.get("mimeType") if isinstance(content, dict) else None
    mime = mime.lower() if isinstance(mime, str) else ""
    return (
        entry.get("_resourceType") in ("script", "stylesheet", "font")
        or "javascript" in mime
        or mime.startswith(("text/css", "font/"))
    )


def _entries(har: dict[str, Any], label: str) -> list[Any]:
    log = har.get("log")
    entries = log.get("entries") if isinstance(log, dict) else None
    if not isinstance(entries, list) or len(entries) > MAX_ENTRIES:
        raise InputError(f"Expected {label} HAR log.entries with at most {MAX_ENTRIES} entries.")
    return entries


def _session(entries: list[Any], label: str, markers: list[_Markers]) -> _Session:
    session = _Session()
    for n, entry in enumerate(entries, start=1):
        error = InputError(f"Malformed {label} HAR entry {n}.")
        if not isinstance(entry, dict):
            raise error
        request, response = entry.get("request"), entry.get("response")
        if not isinstance(request, dict) or not isinstance(response, dict):
            raise error
        url, method, status = request.get("url"), request.get("method"), response.get("status")
        if not isinstance(url, str) or not isinstance(method, str) or type(status) is not int:
            raise error
        method = method.upper()
        endpoint, key = _locate(method, url, markers)
        item = _Request(n, method, status, endpoint, request, response)
        session.requests.append(item)
        # A CORS preflight succeeds for anyone; it says nothing about the object.
        if key and item.answered and method != "OPTIONS" and not _is_code(entry, response):
            session.objects.setdefault(key, item)
    return session


def _shared_objects(a: _Session, b: _Session) -> tuple[list[dict[str, Any]], int]:
    """Objects that answered both accounts, one row an endpoint."""
    shared = sorted(a.objects.keys() & b.objects.keys(), key=lambda key: a.objects[key].n)
    counts = Counter(a.objects[key].endpoint for key in shared)
    rows: dict[str, dict[str, Any]] = {}
    for key in shared:
        endpoint = a.objects[key].endpoint
        rows.setdefault(
            endpoint,
            {
                "endpoint": endpoint,
                "objects": counts[endpoint],
                "example_entry_a": a.objects[key].n,
                "example_entry_b": b.objects[key].n,
            },
        )
    return list(rows.values()), len(shared)


def _headers(fields: dict[str, Any], *, without: tuple[str, ...] = ()) -> list[str]:
    items = fields.get("headers")
    return [
        f"{item.get('name')}: {item.get('value')}"
        for item in (items if isinstance(items, list) else [])
        if isinstance(item, dict) and str(item.get("name")).lower() not in without
    ]


def _sent(item: _Request) -> str:
    parts = [item.request["url"]]
    data = item.request.get("postData")
    if isinstance(data, dict):
        parts.append(str(data.get("text") or ""))
        params = data.get("params")
        for param in params if isinstance(params, list) else []:
            if isinstance(param, dict):
                parts.append(f"{param.get('name')}={param.get('value')}")
    # The browser adds the address of the page before. Nobody asked for anything with it.
    return "\n".join(parts + _headers(item.request, without=("referer",)))


def _received(item: _Request) -> tuple[str, bool]:
    """What came back, and whether a marker in it could have been seen."""
    response = item.response
    content = response.get("content")
    content = content if isinstance(content, dict) else {}
    text, size, encoding = content.get("text"), content.get("size"), content.get("encoding")
    mime = str(content.get("mimeType") or "").lower()
    readable = True
    if isinstance(text, str) and text:
        if encoding == "base64":
            try:
                raw = base64.b64decode("".join(text.split()), validate=True)
                text = raw.decode("utf-8", "replace")
                raw.decode("utf-8")
            except ValueError:
                readable = False
        elif encoding:
            readable = False
    else:
        empty = size == 0 or (text == "" and size is None)
        bodyless = item.method == "HEAD" or item.status < 200 or 300 <= item.status < 400
        readable = empty or bodyless or item.status in (204, 205)
        text = ""
    parts = [text, str(response.get("statusText") or ""), str(response.get("redirectURL") or "")]
    return "\n".join(parts + _headers(response)), readable or mime.startswith(_MEDIA)


def _search(
    name: str, session: _Session, own: _Markers, other: _Markers
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Look for the other account's markers in one session, and for the account's own: if
    those are nowhere in its own recording, the marker files are wrong or swapped."""
    counts: Counter[str] = Counter()
    findings: list[dict[str, Any]] = []
    own_seen = False
    for item in session.requests:
        if item.method == "OPTIONS":
            continue
        sent, (received, readable) = _sent(item), _received(item)
        if own and not own_seen:
            own_seen = bool(own.found(sent) or own.found(received))
        if not other:
            continue
        counts["unread"] += not readable
        asked = other.found(sent)
        # A page that only repeats what this request typed has not given anything away.
        arrived = other.found(received) - asked
        if arrived:
            kind, severity = "received", "high"
        elif asked and item.answered:
            kind, severity = "answered", "medium"
        elif asked:
            kind, severity = "refused", "info"
        else:
            continue
        counts[kind] += 1
        findings.append(
            {
                "session": name,
                "kind": kind,
                "severity": severity,
                "endpoint": item.endpoint,
                "status": item.status,
                "entry": item.n,
                "markers": sorted(arrived or asked),
            }
        )
    result = {
        "own_markers_seen": own_seen if own else None,
        "searched": bool(other),
        **{kind: counts[kind] if other else None for kind in ("received", "answered", "refused")},
        "bodies_not_readable": counts["unread"] if other else None,
    }
    return result, findings


def _notes(accounts: dict[str, dict[str, Any]]) -> list[str]:
    notes = [
        "The cross-account check compares two recordings only. It cannot prove that access "
        "control is broken: a shared object may be public. Confirm each finding by hand."
    ]
    if not any(account["searched"] for account in accounts.values()):
        notes.append(
            "Without --markers-a and --markers-b only shared object ids are compared. Give each "
            "account's own identifiers to catch one account receiving the other's data."
        )
        return notes
    if any(account["received"] for account in accounts.values()):
        notes.append(
            "One account's session received the other account's marker without sending it. This "
            "is the strongest sign of cross-account exposure. Check those entries first."
        )
    for name, other in (("a", "b"), ("b", "a")):
        account = accounts[name]
        if not account["searched"]:
            notes.append(
                f"Account {name.upper()}'s session was not searched: account {other.upper()}'s "
                f"markers (--markers-{other}) were not supplied."
            )
        if account["own_markers_seen"] is False:
            notes.append(
                f"None of account {name.upper()}'s markers appear in its own recording. Check "
                "their spelling and that the two marker files or recordings are not swapped. "
                "Until then the marker results mean nothing."
            )
        if account["bodies_not_readable"]:
            notes.append(
                f"Account {name.upper()}: {account['bodies_not_readable']} response(s) have no "
                "readable body in the recording, so a marker there would be missed. Export the "
                "HAR with content."
            )
    return notes


def compare_access(
    har_a: dict[str, Any],
    har_b: dict[str, Any],
    *,
    markers_a: list[str] | None = None,
    markers_b: list[str] | None = None,
) -> dict[str, Any]:
    """Compare account A's and account B's recordings. ``markers_a`` / ``markers_b`` are each
    account's *own* private strings. The report refers to them by position, never by value."""
    entries_a, entries_b = _entries(har_a, "account A"), _entries(har_b, "account B")
    if entries_a and entries_a == entries_b:
        raise InputError("Both HAR files hold the same recording. Record each account separately.")
    own_a, own_b = _Markers(markers_a or []), _Markers(markers_b or [])
    if own_a.overlaps(own_b) or own_b.overlaps(own_a):
        raise InputError(
            "A marker of one account also matches a marker of the other. List only strings "
            "that belong to a single account."
        )
    known = [own_a, own_b]
    a, b = _session(entries_a, "account A", known), _session(entries_b, "account B", known)
    shared, shared_total = _shared_objects(a, b)
    in_a, findings_a = _search("a", a, own_a, own_b)
    in_b, findings_b = _search("b", b, own_b, own_a)
    order = {"high": 0, "medium": 1, "info": 2}
    findings = sorted(
        findings_a + findings_b, key=lambda row: (order[row["severity"]], row["entry"])
    )
    accounts = {
        name: {"requests": len(session.requests), "endpoints": len(session.endpoints), **result}
        for name, session, result in (("a", a, in_a), ("b", b, in_b))
    }
    return {
        "accounts": accounts,
        "shared_endpoints": len(a.endpoints & b.endpoints),
        "shared_object_count": shared_total,
        "shared_object_endpoints": len(shared),
        "shared_objects": shared[:_MAX_ROWS],
        "marker_finding_count": len(findings),
        "marker_findings": findings[:_MAX_ROWS],
        "notes": _notes(accounts),
    }
