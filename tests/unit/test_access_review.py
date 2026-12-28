"""Cross-account (IDOR) comparison of two HARs: offline, and no private value gets out."""

from __future__ import annotations

import base64
import json
import socket
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from qytrace.cli import app
from qytrace.cli.review import interactive_review
from qytrace.review import InputError, review
from qytrace.review.access import compare_access, read_markers
from qytrace.review.output import html_report, sections

runner = CliRunner()
SITE = "https://shop.example"

A_MARKERS = ["alice@uni.example", "user-4475"]
B_MARKERS = ["bob@uni.example", "bob-secret-note", "user-5000"]
#: The markers, and the ids that only ever stood in an address or a body.
PRIVATE = (*A_MARKERS, *B_MARKERS, "4475", "5000", "7000", "9981")


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise AssertionError("The comparison must not open a socket")

    monkeypatch.setattr(socket.socket, "connect", refuse)


def _har(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"log": {"version": "1.2", "entries": list(entries)}}


def _call(
    path: str,
    body: str | None = "",
    status: int = 200,
    method: str = "GET",
    *,
    sent: dict[str, Any] | None = None,
    **content: Any,
) -> dict[str, Any]:
    url = path if "://" in path or path.startswith("data:") else SITE + path
    text = {} if body is None else {"text": body}
    return {
        "request": {"method": method, "url": url, **(sent or {})},
        "response": {"status": status, "content": {**text, **content}},
    }


# Account A opens its own order 9981 and, by changing the number, B's order 7000 too.
HAR_A = _har(
    _call("/api/users/4475/profile", '{"email":"alice@uni.example","id":"user-4475"}'),
    _call("/api/orders/9981", '{"owner":"user-4475"}'),
    _call("/api/orders/7000", '{"owner":"user-5000","note":"bob-secret-note"}'),
    _call("/about", "public"),
)
HAR_B = _har(
    _call("/api/users/5000/profile", '{"email":"bob@uni.example","id":"user-5000"}'),
    _call("/api/orders/7000", '{"owner":"user-5000","note":"bob-secret-note"}'),
    _call("/about", "public"),
)


def _in_a(*entries: dict[str, Any], markers: list[str] | None = None) -> dict[str, Any]:
    """What is found in account A's session when it is searched for B's markers."""
    result = compare_access(_har(*entries), HAR_B, markers_b=markers or B_MARKERS)
    account: dict[str, Any] = result["accounts"]["a"]
    return account


def _kinds(*entries: dict[str, Any], markers: list[str] | None = None) -> tuple[int, int, int]:
    account = _in_a(*entries, markers=markers)
    return account["received"], account["answered"], account["refused"]


RECEIVED, ANSWERED, REFUSED, NOTHING = (1, 0, 0), (0, 1, 0), (0, 0, 1), (0, 0, 0)


def _shared(a: dict[str, Any], b: dict[str, Any]) -> int:
    count: int = compare_access(_har(a), _har(b, _call("/other")))["shared_object_count"]
    return count


def _endpoint(path: str, markers: list[str] | None = None, method: str = "GET") -> str:
    """How an address looks in the report."""
    call = _call(path, "bob-secret-note", method=method)
    result = compare_access(_har(call), HAR_B, markers_b=["bob-secret-note", *(markers or [])])
    endpoint: str = result["marker_findings"][0]["endpoint"]
    return endpoint


class TestSharedObjects:
    def test_the_object_both_accounts_got_is_reported(self) -> None:
        access = compare_access(HAR_A, HAR_B)
        assert access["shared_objects"] == [
            {
                "endpoint": "GET shop.example/api/orders/{id}",
                "objects": 1,
                "example_entry_a": 3,
                "example_entry_b": 2,
            }
        ]
        assert access["shared_object_count"] == 1
        assert access["shared_endpoints"] == 3  # the profile, the order and /about

    @pytest.mark.parametrize(
        "path",
        [
            "/doc/123e4567-e89b-12d3-a456-426614174000",
            "/avatar/7000.png",
            "/orders/ORD-1234",
            "/watch/dQw4w9WgXcQ",
            "/users/bob@uni.example",
            "/users/bob%40uni.example",
            "/order?id=7",
            "/order?orderId=7000",
            "/order?user_id=7000",
        ],
    )
    def test_what_names_an_object(self, path: str) -> None:
        assert _shared(_call(path), _call(path)) == 1

    @pytest.mark.parametrize(
        "path",
        [
            "/api/v2/health",
            "/oauth2/login",
            "/api/orders?page=1&limit=20",
            "/orders?_=1700000000001",
            "/oauth/authorize?client_id=abc12345",
            "data:image/png;base64,iVBORw0KGgo12345",
        ],
    )
    def test_what_does_not(self, path: str) -> None:
        assert _shared(_call(path), _call(path)) == 0

    def test_a_different_object_or_method_is_not_shared(self) -> None:
        assert _shared(_call("/orders/1"), _call("/orders/2")) == 0
        assert _shared(_call("/orders/1"), _call("/orders/1", method="DELETE")) == 0

    def test_an_unrelated_parameter_or_a_final_slash_does_not_hide_it(self) -> None:
        assert _shared(_call("/orders/1?_=1700000000001"), _call("/orders/1/?utm=mail")) == 1

    @pytest.mark.parametrize("status", [0, 302, 403, 404, 500])
    def test_both_accounts_must_have_been_answered(self, status: int) -> None:
        assert _shared(_call("/orders/1", status=status), _call("/orders/1")) == 0

    def test_an_unchanged_copy_counts_as_an_answer(self) -> None:
        assert _shared(_call("/orders/1", status=304), _call("/orders/1")) == 1

    def test_preflights_and_code_say_nothing_about_access(self) -> None:
        preflight = _call("/orders/1", method="OPTIONS")
        assert _shared(preflight, preflight) == 0
        script = _call("/js/chunk-12345.js", mimeType="application/javascript")
        assert _shared(script, script) == 0

    def test_the_total_is_complete_when_the_rows_are_not(self) -> None:
        words = [f"{a}{b}" for a in "abcdefgh" for b in "abcdefgh"]
        calls = [_call(f"/{word}/{n}") for word in words for n in (1, 2)]
        access = compare_access(_har(*calls), _har(*calls, _call("/x")))
        assert (access["shared_object_count"], access["shared_object_endpoints"]) == (128, 64)
        assert len(access["shared_objects"]) == 50


class TestMarkers:
    def test_the_other_accounts_data_in_a_response_is_a_high_finding(self) -> None:
        access = compare_access(HAR_A, HAR_B, markers_a=A_MARKERS, markers_b=B_MARKERS)
        assert access["marker_findings"] == [
            {
                "session": "a",
                "kind": "received",
                "severity": "high",
                "endpoint": "GET shop.example/api/orders/{id}",
                "status": 200,
                "entry": 3,
                "markers": [2, 3],
            }
        ]
        assert access["accounts"]["a"]["received"] == 1
        assert access["accounts"]["b"]["received"] == 0

    def test_a_page_that_repeats_what_was_typed_gives_nothing_away(self) -> None:
        typed = "/find?email=bob%40uni.example"
        assert _kinds(_call(typed, "Nobody called bob@uni.example", 404)) == REFUSED
        assert _kinds(_call(typed, "bob@uni.example")) == ANSWERED
        assert _kinds(_call(typed, "bob@uni.example user-5000")) == RECEIVED

    def test_a_refusal_that_names_the_owner_still_gives_them_away(self) -> None:
        assert _kinds(_call("/orders/7000", "Belongs to bob@uni.example", 403)) == RECEIVED

    def test_a_form_field_is_a_request_too(self) -> None:
        params = {"postData": {"params": [{"name": "email", "value": "bob@uni.example"}]}}
        text = {"postData": {"text": "email=bob%40uni.example"}}
        for sent in (params, text):
            assert _kinds(_call("/find", method="POST", sent=sent)) == ANSWERED

    def test_the_address_of_the_page_before_is_not_a_request(self) -> None:
        sent = {"headers": [{"name": "Referer", "value": f"{SITE}/users/user-5000"}]}
        assert _kinds(_call("/logo", sent=sent)) == NOTHING
        assert _kinds(_call("/orders", "user-5000", sent=sent)) == RECEIVED

    @pytest.mark.parametrize("body", ['{"price":150001}', '{"n":0.5000}', "5000.75", "x5000"])
    def test_a_number_inside_another_is_not_a_match(self, body: str) -> None:
        assert _kinds(_call("/x", body), markers=["5000"]) == NOTHING

    @pytest.mark.parametrize("body", ['{"id":5000}', "[4475,5000]", "id=5000.", "user_5000"])
    def test_the_number_itself_is(self, body: str) -> None:
        assert _kinds(_call("/x", body), markers=["5000"]) == RECEIVED

    @pytest.mark.parametrize(
        "body",
        [
            json.dumps({"note": "Секрет Боба 🙂"}),
            json.dumps({"inner": json.dumps({"note": "Секрет Боба 🙂"})}),
            "<p>&#1057;екрет Боба 🙂</p>",
            "note=%D0%A1%D0%B5%D0%BA%D1%80%D0%B5%D1%82+%D0%91%D0%BE%D0%B1%D0%B0+🙂",
            "СЕКРЕТ БОБА 🙂",
        ],
    )
    def test_a_marker_is_found_however_the_server_wrote_it(self, body: str) -> None:
        assert _kinds(_call("/x", body), markers=["секрет боба 🙂"]) == RECEIVED

    def test_a_base64_body_is_read(self) -> None:
        body = base64.b64encode(b"bob@uni.example").decode()
        assert _kinds(_call("/x", body, encoding="base64")) == RECEIVED

    def test_a_header_is_part_of_the_response(self) -> None:
        call = _call("/x", status=302)
        call["response"]["headers"] = [{"name": "Location", "value": "/users/user-5000"}]
        assert _kinds(call) == RECEIVED

    def test_a_marker_at_the_very_end_of_a_large_body_is_found(self) -> None:
        assert _kinds(_call("/x", "x " * 1_000_000 + "bob-secret-note")) == RECEIVED

    def test_many_probes_do_not_hide_a_leak_and_every_finding_is_counted(self) -> None:
        probes = [_call("/find?u=user-5000", status=403)] * 60
        leaks = [_call("/leak", "bob-secret-note")] * 70
        access = compare_access(_har(*probes, *leaks), HAR_B, markers_b=B_MARKERS)
        assert access["accounts"]["a"]["received"] == 70
        assert access["accounts"]["a"]["refused"] == 60
        assert access["marker_finding_count"] == 130
        assert [row["kind"] for row in access["marker_findings"]] == ["received"] * 50


class TestWhatTheResultIsWorth:
    """A zero is only good news if something was looked at."""

    def test_a_session_that_was_not_searched_is_not_a_zero(self) -> None:
        access = compare_access(HAR_A, HAR_B, markers_b=B_MARKERS)
        assert access["accounts"]["b"]["received"] is None
        assert any("B's session was not searched" in note for note in access["notes"])

    @pytest.mark.parametrize(
        ("call", "unread"),
        [
            (_call("/x", None), 1),
            (_call("/x", None, size=900), 1),
            (_call("/x", "", size=900), 1),
            (_call("/x", "%%%", encoding="base64"), 1),
            (_call("/x", base64.b64encode(b"%PDF\xff\xfe").decode(), encoding="base64"), 1),
            (_call("/x", None, size=0), 0),
            (_call("/x", None, 204), 0),
            (_call("/x", None, 302), 0),
            (_call("/x", None, method="HEAD"), 0),
            (_call("/x", None, mimeType="image/png"), 0),
            (_call("/x", "text"), 0),
        ],
    )
    def test_a_body_that_could_not_be_read_is_counted(
        self, call: dict[str, Any], unread: int
    ) -> None:
        assert _in_a(call)["bodies_not_readable"] == unread

    def test_missing_bodies_are_explained(self) -> None:
        access = compare_access(_har(_call("/x", None)), HAR_B, markers_b=B_MARKERS)
        assert any("no readable body" in note for note in access["notes"])

    def test_swapped_marker_files_are_noticed(self) -> None:
        only_own = _har(HAR_A["log"]["entries"][0])
        right = compare_access(only_own, HAR_B, markers_a=A_MARKERS, markers_b=B_MARKERS)
        swapped = compare_access(only_own, HAR_B, markers_a=B_MARKERS, markers_b=A_MARKERS)
        assert not any("swapped" in note for note in right["notes"])
        assert sum("swapped" in note for note in swapped["notes"]) == 2

    def test_one_recording_given_twice_is_refused(self) -> None:
        with pytest.raises(InputError, match="same recording"):
            compare_access(HAR_A, json.loads(json.dumps(HAR_A)))

    @pytest.mark.parametrize("other", ["shared-team", "SHARED-TEAM", "shared-team@uni.example"])
    def test_a_marker_that_fits_both_accounts_is_refused(self, other: str) -> None:
        with pytest.raises(InputError, match="single account") as caught:
            compare_access(HAR_A, HAR_B, markers_a=["shared-team"], markers_b=[other])
        assert other not in str(caught.value)


class TestNothingPrivateGetsOut:
    @pytest.mark.parametrize(
        ("path", "shown"),
        [
            ("/users/bob@uni.example/orders", "GET shop.example/users/{id}/orders"),
            ("/files/ORD-1234/view", "GET shop.example/files/{id}/view"),
            ("/api/v2/oauth2/me", "GET shop.example/api/v2/{...}/me"),
            ("/search?q=private+words&page=2", "GET shop.example/search"),
            ("/order?user_id=7", "GET shop.example/order?user_id={id}"),
            ("/a%1B[31mb/%3Cscript%3E", "GET shop.example/{...}/{...}"),
            ("https://name:pass@shop.example/x", "GET shop.example/x"),
            ("https://[broken/x", "GET shop.example/x".replace("shop.example", "[broken")),
            ("https://ho st/x", "GET {host}/x"),
            ("data:text/plain,private", "GET (not a web address)"),
            ("/", "GET shop.example/"),
        ],
    )
    def test_an_address_is_blanked(self, path: str, shown: str) -> None:
        assert _endpoint(path) == shown

    def test_a_marker_is_blanked_wherever_it_stands(self) -> None:
        # A plain word looks like any other part of a path until it is named as a marker.
        assert _endpoint("/u/bobby/posts") == "GET shop.example/u/bobby/posts"
        assert _endpoint("/u/bobby/posts", ["bobby"]) == "GET shop.example/u/{id}/posts"
        assert _endpoint("https://bobby.app.example/x", ["bobby"]) == "GET {id}.app.example/x"
        assert _endpoint("/u/notbobby/posts", ["bobby"]) == "GET shop.example/u/{...}/posts"
        assert "team" not in _endpoint("/team/private", ["team/private"])
        assert "team" not in _endpoint("/team/privateer", ["team/private"])

    def test_an_odd_method_is_not_repeated(self) -> None:
        assert _endpoint("/x", method="bob-secret").startswith("OTHER ")

    def test_the_whole_report_holds_no_private_value(self, tmp_path: Path) -> None:
        extra = _har(
            *HAR_A["log"]["entries"],
            _call("/users/bob@uni.example/orders/7000?note=bob-secret-note", "user-5000"),
        )
        files = _write(tmp_path, extra, HAR_B)
        report = review(**files)
        text = json.dumps(report) + html_report(report) + str(list(sections(report)))
        assert report["access"]["accounts"]["a"]["received"] == 2
        assert [value for value in PRIVATE if value in text] == []


class TestBadInput:
    def test_marker_numbers_follow_the_file(self) -> None:
        assert read_markers({"markers": [" abcd ", "ABCD", "wxyz"]}, "account A") == [
            "abcd",
            "ABCD",
            "wxyz",
        ]

    @pytest.mark.parametrize(
        ("markers", "message"),
        [
            (None, "non-empty"),
            ([], "non-empty"),
            (["good", 5], "Marker 2 of account A must be a string"),
            (["good", " ab "], "Marker 2 of account A must be at least 4"),
            (["x" * 5] * 201, "at most 200"),
        ],
    )
    def test_a_bad_marker_file_is_refused(self, markers: Any, message: str) -> None:
        with pytest.raises(InputError, match=message):
            read_markers({"markers": markers}, "account A")

    @pytest.mark.parametrize(
        "har",
        [
            {},
            {"log": {"entries": {}}},
            _har("x"),  # type: ignore[arg-type]
            _har({"request": {}, "response": {}}),
            _har({"request": {"url": "x", "method": 1}, "response": {"status": 200}}),
            _har({"request": {"url": "x", "method": "GET"}, "response": {"status": True}}),
        ],
    )
    def test_a_broken_second_recording_is_refused(self, har: dict[str, Any]) -> None:
        with pytest.raises(InputError, match="account B"):
            compare_access(HAR_A, har)


def _write(
    folder: Path, a: dict[str, Any], b: dict[str, Any], *, markers: bool = True
) -> dict[str, Path]:
    content: dict[str, Any] = {"har": a, "access": b}
    if markers:
        content |= {"markers_a": {"markers": A_MARKERS}, "markers_b": {"markers": B_MARKERS}}
    for name, value in content.items():
        (folder / name).write_text(json.dumps(value), encoding="utf-8")
    return {name: folder / name for name in content}


class TestCommand:
    def test_the_comparison_joins_the_review(self, tmp_path: Path) -> None:
        report = review(**_write(tmp_path, HAR_A, HAR_B, markers=False))
        assert report["access"]["shared_object_count"] == 1
        assert "notes" not in report["access"]
        assert any("compares two recordings only" in note for note in report["notes"])
        assert any("Without --markers-a" in note for note in report["notes"])

    @pytest.mark.parametrize(
        ("options", "message"),
        [
            ({"access": Path("b")}, "supply --har"),
            ({"har": Path("a"), "markers_b": Path("m")}, "needs --access"),
            ({"har": Path("a"), "markers_a": Path("m")}, "needs --access"),
            ({"markers_a": Path("m")}, "needs --access"),
            ({"demo": True, "access": Path("b")}, "on its own"),
        ],
    )
    def test_options_that_belong_together(self, options: dict[str, Any], message: str) -> None:
        with pytest.raises(InputError, match=message):
            review(**options)

    def test_the_command_prints_and_saves_it(self, tmp_path: Path) -> None:
        files = _write(tmp_path, HAR_A, HAR_B)
        out = tmp_path / "saved"
        args = [f"--{name.replace('_', '-')}={path}" for name, path in files.items()]
        result = runner.invoke(app, ["review", *args, "--save", str(out)])
        assert result.exit_code == 0, result.output
        assert "Cross-account access" in result.output
        assert "HIGH · entry 3 of A" in result.output
        saved = "".join(
            (out / f"review.{kind}").read_text(encoding="utf-8") for kind in ("json", "html")
        )
        assert "A received B&#x27;s data" in saved
        assert [value for value in PRIVATE if value in saved + result.output] == []

    def test_the_menu_asks_for_the_second_account(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
    ) -> None:
        files = _write(tmp_path, HAR_A, HAR_B)
        answers = iter(["", str(files["har"]), "", str(files["access"]), "", str(files["markers_b"])])
        monkeypatch.setattr("typer.prompt", lambda *_, **__: next(answers))
        interactive_review()
        assert "HIGH · entry 3 of A" in capsys.readouterr().out
        assert next(answers, None) is None
