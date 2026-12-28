"""Old addresses of a site that still answer although no page links to them any more.

``deep-recon`` asks web archives which addresses a site used to have, and httpx opens
them. What answers and what the crawl did not meet is worth a look: a removed page that
is still served gets no updates, an old API version keeps its old holes, a backup was
never meant to be public.

No request is made here. A site that answers "200 OK" to anything (a single-page app,
a custom "not found" page) would make every old address look alive, so an answer that
several addresses of one host share, byte for byte in size and with one title, is not
counted.
"""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterable, Sequence
from urllib.parse import urlsplit

from qytrace.pipeline.schemas import HttpxResult, KatanaResult, PostureFinding, ToolRecord

__all__ = ["TOOL", "findings"]

#: ``tool`` of the findings this check adds.
TOOL = "forgotten"
#: One answer given for this many addresses of a host is its answer to anything.
_CATCH_ALL = 3
#: How many addresses the finding of a host names.
_NAMED = 10

#: A file that is a copy, a dump, a log or settings, by its extension.
_SENSITIVE = re.compile(
    r"\.(?:bak|backup|old|orig|save|swp|sql|dump|sqlite3?|db|tar|t?gz|bz2|7z|rar|zip|log|env|ini|conf|cfg|ya?ml|pem|key)$",
    re.I,
)
_VERSION = re.compile(r"/v(\d{1,2})(?=/|$)")

_Address = tuple[str, str]


def _address(url: str) -> _Address | None:
    """``(host, path)``, which is what two spellings of one page share."""
    try:
        parts = urlsplit(url)
        return (parts.netloc.lower(), parts.path.rstrip("/")) if parts.netloc else None
    except ValueError:
        return None


def _answer(record: HttpxResult) -> tuple[int, str]:
    return record.content_length, record.title


def findings(records: Iterable[ToolRecord], archived: Sequence[ToolRecord]) -> list[PostureFinding]:
    """One finding per forgotten file that looks sensitive and per outdated API version,
    and one per host for the rest of its forgotten pages.

    ``archived`` are httpx's records of the addresses an archive named.
    """
    linked = {address for r in records if isinstance(r, KatanaResult) and (address := _address(r.url))}
    alive: dict[str, list[HttpxResult]] = defaultdict(list)
    seen: set[_Address] = set()
    for record in archived:
        address = _address(record.target)
        if not isinstance(record, HttpxResult) or not 200 <= record.status_code < 300 or address is None:
            continue
        if not address[1] or address in seen:  # the front page is no news
            continue
        seen.add(address)
        alive[address[0]].append(record)

    newest: dict[tuple[str, str], int] = {}
    for host, path in linked:
        for match in _VERSION.finditer(path):
            api = (host, path[: match.start()])
            newest[api] = max(newest.get(api, 0), int(match[1]))

    out: list[PostureFinding] = []
    for host, pages in sorted(alive.items()):
        shared = {answer for answer, times in Counter(map(_answer, pages)).items() if times >= _CATCH_ALL}
        plain: list[str] = []
        outdated: dict[str, str] = {}
        for page in pages:
            address = _address(page.url)
            if address is None or address in linked or _answer(page) in shared:
                continue
            path = address[1]
            version = _VERSION.search(path)
            if _SENSITIVE.search(path):
                out.append(_sensitive(page.url))
            elif version and int(version[1]) < newest.get((host, path[: version.start()]), 0):
                outdated.setdefault(path[: version.end()], page.url)
            else:
                plain.append(page.url)
        out += [_old_api(url, base) for base, url in outdated.items()]
        if plain:
            out.append(_pages(pages[0].url, host, sorted(plain)))
    return out


def _sensitive(url: str) -> PostureFinding:
    return PostureFinding.make(
        TOOL, "forgotten-file", url,
        name="Forgotten backup, log or settings file",
        severity="medium",
        description="A web archive remembers this file, no page links to it, and the site still serves it.",
        remediation="Remove it from the server. If it held passwords or keys, replace them: archives may have a copy.",
        tags=["exposure", "forgotten"],
    )


def _old_api(url: str, base: str) -> PostureFinding:
    return PostureFinding.make(
        TOOL, "forgotten-api-version", url,
        name="Old API version still answers",
        severity="low",
        description=f"The site itself uses a newer version, but {base} still answers. Old versions often "
        "miss the checks added later.",
        remediation="Switch the old version off, or give it the same access checks as the current one.",
        tags=["api", "forgotten"],
    )


def _pages(url: str, host: str, urls: list[str]) -> PostureFinding:
    named = ", ".join(urls[:_NAMED]) + (f" and {len(urls) - _NAMED} more" if len(urls) > _NAMED else "")
    parts = urlsplit(url)
    return PostureFinding.make(
        TOOL, "forgotten-pages", f"{parts.scheme}://{host}",
        name="Pages nobody links to still answer",
        severity="info",
        description=f"{len(urls)} address(es) from web archives still answer, and the crawl met no link to them: {named}",
        remediation="Check whether each is still needed, and remove the ones that are not.",
        tags=["forgotten"],
    )
