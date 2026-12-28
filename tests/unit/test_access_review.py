"""Cross-account (IDOR) comparison of two HARs: offline, and it leaks no raw value."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from qytrace.cli import app
from qytrace.review import InputError, review
from qytrace.review.access import compare_access, read_markers
from qytrace.review.output import html_report

runner = CliRunner()

# Account B's private strings; none of these may ever appear in a report.
B_EMAIL = "bob@uni.example"
B_NOTE = "bob-secret-note-9z"
B_ID = "5000"
SECRETS = (B_EMAIL, B_NOTE, B_ID, "alice@uni.example", "4475", "7000", "9981")


def _har(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"log": {"version": "1.2", "entries": list(entries)}}


def _get(url: str, status: int = 200, body: str = "", method: str = "GET") -> dict[str, Any]:
    return {"request": {"method": method, "url": url}, "response": {"status": status, "content": {"text": body}}}


# Account A reaches its own order 9981 and, by swapping the id, B's order 7000 too.
HAR_A = _har(
    _get("https://shop.example/api/users/4475/profile", body='{"email":"alice@uni.example","id":4475}'),
    _get("https://shop.example/api/orders/9981", body='{"owner":4475}'),
    _get("https://shop.example/api/orders/7000", body=f'{{"owner":{B_ID},"note":"{B_NOTE}","email":"{B_EMAIL}"}}'),
    _get("https://shop.example/about", body="public"),
)
HAR_B = _har(
    _get("https://shop.example/api/users/5000/profile", body=f'{{"email":"{B_EMAIL}","id":{B_ID}}}'),
    _get("https://shop.example/api/orders/7000", body=f'{{"owner":{B_ID},"note":"{B_NOTE}"}}'),
    _get("https://shop.example/about", body="public"),
)


def _blob(report: dict[str, Any]) -> str:
    return json.dumps(report) + "\n" + html_report(report)


def test_the_same_object_reached_by_both_accounts_is_reported() -> None:
    access = compare_access(HAR_A, HAR_B)
    (row,) = access["shared_objects"]
    assert row["endpoint"] == "GET shop.example/api/orders/{id}"
    assert (row["objects"], row["example_entry_a"], row["example_entry_b"]) == (1, 3, 2)
    assert access["shared_object_count"] == 1
    assert access["shared_endpoints"] == 3  # the profile, the order and /about templates
    assert not access["markers_supplied"] and access["leaked_to_other_account"] == 0


def test_a_marker_in_the_other_accounts_response_is_a_high_finding() -> None:
    access = compare_access(HAR_A, HAR_B, markers_b=[B_EMAIL, B_NOTE, B_ID], markers_a=["alice@uni.example", "4475"])
    received = [f for f in access["marker_findings"] if f["severity"] == "high"]
    assert access["leaked_to_other_account"] == 1
    (leak,) = received
    assert leak["entry"] == 3 and leak["where"] == "response"
    assert leak["endpoint"] == "GET shop.example/api/orders/{id}"
    assert leak["direction"] == "Account A received account B's data"
    assert leak["markers"] == ["account B#1", "account B#2", "account B#3"]


def test_a_marker_only_in_a_request_is_a_mere_reference() -> None:
    probing = _har(_get(f"https://shop.example/api/orders/7000?token={B_NOTE}", body="denied", status=403))
    access = compare_access(probing, HAR_B, markers_b=[B_NOTE])
    (finding,) = access["marker_findings"]
    assert finding["severity"] == "info" and finding["where"] == "request"
    assert finding["direction"] == "Account A's session referenced account B"
    assert access["leaked_to_other_account"] == 0


def test_no_raw_value_ever_reaches_the_report() -> None:
    access = compare_access(HAR_A, HAR_B, markers_b=[B_EMAIL, B_NOTE, B_ID], markers_a=["alice@uni.example", "4475"])
    blob = json.dumps(access)
    for secret in SECRETS:
        assert secret not in blob, secret
    # The endpoint template blanks the id; the concrete object id never shows.
    assert "orders/{id}" in blob and "/orders/7000" not in blob


def test_a_redirect_is_not_a_successful_shared_object() -> None:
    a = _har(_get("https://s.example/api/x/1", status=302))
    b = _har(_get("https://s.example/api/x/1", status=200))
    assert compare_access(a, b)["shared_object_count"] == 0


def test_a_version_segment_is_not_mistaken_for_an_object_id() -> None:
    a = _har(_get("https://s.example/api/v2/health"))
    b = _har(_get("https://s.example/api/v2/health"))
    access = compare_access(a, b)
    # /api/v2/health carries no id, so it is a shared endpoint but not a shared object.
    assert access["shared_endpoints"] == 1 and access["shared_object_count"] == 0


def test_a_uuid_object_shared_by_both_is_found() -> None:
    uid = "123e4567-e89b-12d3-a456-426614174000"
    access = compare_access(_har(_get(f"https://s.example/doc/{uid}")), _har(_get(f"https://s.example/doc/{uid}")))
    assert access["shared_object_count"] == 1
    assert access["shared_objects"][0]["endpoint"] == "GET s.example/doc/{id}"


def test_credentials_in_a_url_do_not_become_the_host() -> None:
    access = compare_access(
        _har(_get("https://user:pw@s.example/api/items/7")),
        _har(_get("https://s.example/api/items/7")),
    )
    assert access["shared_objects"][0]["endpoint"] == "GET s.example/api/items/{id}"


class TestMarkerFile:
    def test_it_lowercases_and_dedups(self) -> None:
        assert read_markers({"markers": ["ABC1", "abc1", "Xyz2"]}, "account A") == ["abc1", "xyz2"]

    @pytest.mark.parametrize(
        ("obj", "message"),
        [
            ({}, "non-empty"),
            ({"markers": []}, "non-empty"),
            ({"markers": ["good", 5]}, "must be a string"),
            ({"markers": ["ab"]}, "at least 4"),
            ({"markers": ["x" * 5] * 201}, "at most 200"),
        ],
    )
    def test_a_bad_marker_file_is_refused(self, obj: dict[str, Any], message: str) -> None:
        with pytest.raises(InputError, match=message):
            read_markers(obj, "account A")


class TestReviewWiring:
    @staticmethod
    def _write(tmp: Path) -> tuple[Path, Path]:
        a, b = tmp / "a.har", tmp / "b.har"
        a.write_text(json.dumps(HAR_A), encoding="utf-8")
        b.write_text(json.dumps(HAR_B), encoding="utf-8")
        return a, b

    def test_review_adds_the_access_section_and_a_warning_note(self, tmp_path: Path) -> None:
        a, b = self._write(tmp_path)
        report = review(har=a, access=b)
        assert report["access"]["shared_object_count"] == 1
        assert any("Cross-account check compares two recordings" in note for note in report["notes"])
        assert any("Without --markers" in note for note in report["notes"])

    def test_markers_turn_the_note_into_a_leak_warning(self, tmp_path: Path) -> None:
        a, b = self._write(tmp_path)
        mb = tmp_path / "mb.json"
        mb.write_text(json.dumps({"markers": [B_EMAIL, B_NOTE, B_ID]}), encoding="utf-8")
        report = review(har=a, access=b, markers_b=mb)
        assert report["access"]["leaked_to_other_account"] == 1
        assert any("received the other account's marker" in note for note in report["notes"])
        assert all(secret not in _blob(report) for secret in SECRETS)

    @pytest.mark.parametrize(
        ("kwargs", "message"),
        [
            ({"access": Path("b.har")}, "supply --har"),
            ({"har": Path("a.har"), "markers_b": Path("m.json")}, "needs --access"),
            ({"markers_a": Path("m.json")}, "needs --har"),
            ({"demo": True, "access": Path("b.har"), "har": Path("a.har")}, "on its own"),
        ],
    )
    def test_the_options_that_belong_together_are_required_together(
        self, kwargs: dict[str, Any], message: str
    ) -> None:
        with pytest.raises(InputError, match=message):
            review(**kwargs)

    def test_the_cli_runs_the_comparison_and_saves_it(self, tmp_path: Path) -> None:
        a, b = self._write(tmp_path)
        mb = tmp_path / "mb.json"
        mb.write_text(json.dumps({"markers": [B_EMAIL, B_NOTE, B_ID]}), encoding="utf-8")
        out = tmp_path / "session"
        result = runner.invoke(
            app,
            ["review", "--har", str(a), "--access", str(b), "--markers-b", str(mb), "--save", str(out)],
        )
        assert result.exit_code == 0, result.output
        assert "Cross-account access" in result.output
        saved = (out / "review.json").read_text(encoding="utf-8") + (out / "review.html").read_text(encoding="utf-8")
        assert all(secret not in saved for secret in SECRETS)
