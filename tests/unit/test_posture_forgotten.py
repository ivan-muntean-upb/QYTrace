"""Old addresses that still answer and that no page links to (offline)."""

from __future__ import annotations

import json

import pytest

from qytrace.core import steps
from qytrace.core.events import Note, RunObserver
from qytrace.pipeline.engine import Node, NodeResult, PipelineResult
from qytrace.pipeline.schemas import ToolRecord, validate_record
from qytrace.posture import forgotten

pytestmark = pytest.mark.usefixtures("prints_nothing")

_SITE = "https://shop.example.com"


def _opened(path: str, *, status: int = 200, size: int | None = None, title: str = "") -> ToolRecord:
    size = 100 + len(path) if size is None else size
    page = {"url": _SITE + path, "status_code": status, "content_length": size, "title": title}
    return validate_record("httpx", json.dumps(page), 1)


def _linked(path: str) -> ToolRecord:
    return validate_record("katana", json.dumps({"request": {"endpoint": _SITE + path}}), 1)


def _ids(crawled: list[str], opened: list[ToolRecord]) -> list[tuple[str, str]]:
    found = forgotten.findings([_linked(path) for path in crawled], opened)
    return [(finding.template_id, finding.target.removeprefix(_SITE)) for finding in found]


def test_a_backup_nobody_links_to_is_its_own_finding() -> None:
    (finding,) = forgotten.findings([_linked("/")], [_opened("/dump/2019.sql")])
    assert (finding.template_id, finding.severity) == ("forgotten-file", "medium")
    assert finding.target == f"{_SITE}/dump/2019.sql"


def test_an_old_api_version_counts_only_beside_a_newer_one() -> None:
    old = [_opened("/api/v1/users"), _opened("/api/v1/orders")]
    assert _ids(["/api/v2/users"], old) == [("forgotten-api-version", "/api/v1/users")]
    assert _ids(["/"], old) == [("forgotten-pages", "")], "the only version there is may be the current one"


def test_other_pages_of_a_host_are_one_finding() -> None:
    (finding,) = forgotten.findings([_linked("/")], [_opened(f"/old/page{'x' * n}") for n in range(12)])
    assert finding.template_id == "forgotten-pages" and finding.severity == "info"
    assert "12 address(es)" in finding.info["description"] and "and 2 more" in finding.info["description"]


def test_what_is_linked_closed_or_the_front_page_is_not_forgotten() -> None:
    opened = [
        _opened("/about/"),  # linked, with another spelling
        _opened("/"),
        _opened("/gone.sql", status=404),
        _opened("/login.sql", status=302),
        _opened("/admin.sql", status=403),
    ]
    assert _ids(["/about"], opened) == []


def test_a_site_that_answers_ok_to_anything_is_not_believed() -> None:
    app = [_opened(path, size=512, title="App") for path in ("/a.sql", "/b.zip", "/c")]
    assert _ids(["/"], [*app, _opened("/real.sql", size=9000)]) == [("forgotten-file", "/real.sql")]


def _result(*, crawl_ok: bool = True, archive: str = "urlfinder") -> PipelineResult:
    opened = [_opened("/dump.sql")]
    nodes = [
        Node(tool="katana", stage="pages"),
        Node(tool=archive, stage="archived"),
        Node(tool="httpx", stage="still_open", input_from="archived"),
    ]
    return PipelineResult(
        nodes=[NodeResult(node=node, ok=crawl_ok or node.tool != "katana") for node in nodes],
        records=[_linked("/"), *opened],
        by_stage={"still_open": opened},
    )


def _check(result: PipelineResult) -> list[Note]:
    notes: list[Note] = []

    class Observer(RunObserver):
        def on_note(self, note: Note) -> None:
            notes.append(note)

    steps.check_forgotten(result, Observer())
    return notes


def test_an_old_address_that_is_gone_leaves_the_report() -> None:
    result = _result(crawl_ok=False)
    gone, page = _opened("/gone", status=404), _opened("/missing", status=404)
    result.by_stage["still_open"].append(gone)
    result.records += [gone, page]
    _check(result)
    assert gone not in result.records and page in result.records, "only the archived ones are dropped"


def test_the_step_adds_its_findings_and_says_so() -> None:
    result = _result()
    (note,) = _check(result)
    assert note.level == "warn" and "1 finding(s), 1 of them a backup" in note.text
    assert result.records[-1].tool == "forgotten" and result.checks == ["forgotten"]


@pytest.mark.parametrize("result", [_result(crawl_ok=False), _result(archive="ffuf")], ids=["no crawl", "no archive"])
def test_without_the_crawl_or_the_archive_nothing_is_claimed(result: PipelineResult) -> None:
    assert _check(result) == [] and result.checks == [] and len(result.records) == 2
