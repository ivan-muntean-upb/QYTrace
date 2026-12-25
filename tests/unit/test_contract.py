"""Contract checks use synthetic documents and do not contact any service."""

from __future__ import annotations

import base64
import json
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml
from typer.testing import CliRunner

from qytrace.cli import app
from qytrace.review import DEMO_DIR, InputError, review
from qytrace.review.contract_data import read_contract
from qytrace.review.output import html_report
from qytrace.review.shape import MAX_BODY, Shapes

SECRET = "PRIVATE_673512"
BASE = "https://local.example/api"
runner = CliRunner()


@pytest.fixture(autouse=True)
def offline(monkeypatch: pytest.MonkeyPatch) -> None:
    def fail(*args: object, **kwargs: object) -> None:
        pytest.fail("A file review cannot use the network or a subprocess")

    monkeypatch.setattr(socket, "getaddrinfo", fail)
    monkeypatch.setattr(socket.socket, "connect", fail)
    monkeypatch.setattr(subprocess, "Popen", fail)


def _entry(
    path: str = "/records/10", status: int = 200, body: str = '{"count": 2}'
) -> dict[str, Any]:
    return {
        "request": {"method": "GET", "url": BASE + path + "?token=" + SECRET},
        "response": {
            "status": status,
            "headers": [],
            "content": {"mimeType": "application/json", "text": body},
        },
    }


def _doc() -> dict[str, Any]:
    return {
        "openapi": "3.1.0",
        "info": {"version": "1", "title": SECRET},
        "servers": [{"url": BASE + "/"}],
        "paths": {
            "/records/{id}": {"get": {"responses": {"200": {"$ref": "#/components/responses/OK"}}}}
        },
        "components": {
            "responses": {
                "OK": {
                    "description": SECRET,
                    "content": {
                        "application/json": {"schema": {"$ref": "#/components/schemas/Record"}}
                    },
                }
            },
            "schemas": {
                "Record": {
                    "type": "object",
                    "required": ["count"],
                    "properties": {
                        "count": {"type": "integer"},
                        "label": {"enum": ["blue", "red"]},
                    },
                    "additionalProperties": False,
                }
            },
        },
    }


def _write(tmp_path: Path, doc: Any, entries: list[dict[str, Any]]) -> tuple[Path, Path]:
    contract, har = tmp_path / "contract.json", tmp_path / "test.har"
    contract.write_text(json.dumps(doc), encoding="utf-8")
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    return contract, har


def _check(tmp_path: Path, doc: Any, *entries: dict[str, Any]) -> dict[str, Any]:
    contract, har = _write(tmp_path, doc, list(entries))
    return review(har=har, openapi=contract)["contract"]


def test_demo_explains_the_documentation_gap() -> None:
    result = review(demo=True)
    data = result["contract"]
    assert data["matched_entries"] == data["observed_operations"] == 2
    assert data["consistent"] == data["skipped"] == data["mismatches"] == 1
    assert data["examples"] == [
        {"entry": 2, "reason": "unexpected_status", "status": 401, "outcome": "mismatch"}
    ]
    assert "unexpected status" in html_report(result)


def test_methods_origins_and_concrete_paths(tmp_path: Path) -> None:
    spec = _doc()
    spec["paths"]["/records/current"] = {"get": {"responses": {"201": {}}}}
    other = _entry()
    other["request"]["url"] = "https://other.example/api/records/10"
    post = _entry()
    post["request"]["method"] = "POST"
    result = _check(
        tmp_path,
        spec,
        other,
        post,
        _entry("/records/current"),
        _entry(),
        _entry("/records/"),
        _entry("/records/1/detail"),
    )
    assert result["skipped"] == 4 and result["consistent"] == 1
    assert result["examples"] == [
        {"entry": 3, "reason": "unexpected_status", "status": 200, "outcome": "mismatch"}
    ]


def test_ambiguous_template_is_skipped(tmp_path: Path) -> None:
    spec = _doc()
    spec["paths"]["/{category}/10"] = {"get": {"responses": {"200": {}}}}
    actual = _check(tmp_path, spec, _entry())
    assert actual["matched_entries"] == 0 and actual["skipped"] == 1


def test_relative_origin_and_mixed_hosts(tmp_path: Path) -> None:
    spec = _doc()
    spec["servers"] = [{"url": "/api"}]
    result = _check(tmp_path, spec, _entry())
    assert result["consistent"] == 1 and result["inferred_origin"]
    other = _entry()
    other["request"]["url"] = "https://other.example/api/records/10"
    with pytest.raises(InputError, match="absolute"):
        _check(tmp_path, spec, _entry(), other)


def test_code_and_media_precedence(tmp_path: Path) -> None:
    spec = _doc()
    rules = spec["paths"]["/records/{id}"]["get"]["responses"]
    rules.update({"2XX": {"content": {"text/*": {}}}, "default": {}})
    content = spec["components"]["responses"]["OK"]["content"]
    content["*/*"] = {}
    content["application/*"] = {}
    wrong = _entry(body='{"count":false}')
    wrong["response"]["headers"] = [
        {"name": "CONTENT-TYPE", "value": "application/json; charset=utf-8"}
    ]
    result = _check(
        tmp_path,
        spec,
        wrong,
        _entry(status=201),
        _entry(status=404),
        _entry(status=204),
        _entry(status=0),
    )
    assert result["reasons"] == {
        "wrong_json_type": 1,
        "unexpected_media_type": 1,
        "status_unavailable": 1,
    }
    assert (result["consistent"], result["mismatches"], result["incomplete"]) == (2, 2, 1)


@pytest.mark.parametrize(
    "body,reason",
    [
        ('{"count":1}', ""),
        ('{"count":1.0}', ""),
        ('{"count":true}', "wrong_json_type"),
        ('{"count":1.5}', "wrong_json_type"),
        ('{"count":1,"label":"green"}', "value_outside_enum"),
        ("{}", "missing_required_field"),
        ("[]", "wrong_json_type"),
        ('{"count":1,"extra":2}', "unexpected_field"),
        ('{"count":1,"count":2}', "unreadable_json"),
        ("{", "unreadable_json"),
        ("", "body_unavailable"),
        ('{"count":1e9999}', "unreadable_json"),
    ],
)
def test_shapes(tmp_path: Path, body: str, reason: str) -> None:
    result = _check(tmp_path, _doc(), _entry(body=body))
    assert result["reasons"] == ({reason: 1} if reason else {})
    assert result["consistent"] + result["incomplete"] + result["mismatches"] == 1


def test_body_limit_and_encoding(tmp_path: Path) -> None:
    first = _entry(body=base64.b64encode(b'{"count":2}').decode())
    first["response"]["content"]["encoding"] = "base64"
    missing = _entry()
    del missing["response"]["content"]
    unknown = _entry()
    unknown["response"]["content"]["encoding"] = "unknown"
    result = _check(tmp_path, _doc(), first, missing, unknown, _entry(body="a" * (MAX_BODY + 1)))
    assert result["consistent"] == 1 and result["incomplete"] == 3
    assert result["reasons"] == {
        "media_type_unavailable": 1,
        "unsupported_encoding": 1,
        "body_limit": 1,
    }


def test_recursive_shape_and_limits() -> None:
    doc = _doc()
    shape = Shapes(doc)
    obj = {"type": "array", "items": {"$ref": "#/components/schemas/Record"}}
    assert not shape.check(obj, [{"count": 2}])
    assert shape.check(obj, [{"count": 2}, {}]) == "missing_required_field"
    assert shape.check({"type": ["null", "string"]}, None) == ""
    assert shape.check({"type": "string", "pattern": "unsafe"}, "x") == "unsupported_schema"
    assert shape.check({"type": "number"}, 1) == ""
    assert shape.check({"enum": [1]}, True) == "value_outside_enum"
    assert (
        shape.check({"properties": {"input": {"writeOnly": True}}, "required": ["input"]}, {}) == ""
    )
    doc["openapi"] = "3.0.3"
    assert not shape.check({"type": "string", "nullable": True}, None)
    with pytest.raises(InputError, match="limit"):
        Shapes(doc, remaining=1).check(obj, [{}])


def test_yaml_and_local_refs(tmp_path: Path) -> None:
    spec = _doc()
    rules = spec["paths"]["/records/{id}"]["get"]["responses"]
    rules[200] = rules.pop("200")
    _, har = _write(tmp_path, None, [_entry()])
    path = tmp_path / "spec.yaml"
    path.write_text(yaml.safe_dump(spec), encoding="utf-8")
    assert review(openapi=path, har=har)["contract"]["consistent"] == 1


@pytest.mark.parametrize(
    "text",
    [
        "openapi: 3.1.0\nopenapi: 3.0.1\npaths: {}",
        "openapi: 3.1.0\npaths: &alias {name: 2}\nvalues: *alias",
        "openapi: 3.1.0\npaths: {}\nexample: !!custom tag",
        "openapi: 3.1.0\npaths: {}\nexample: .inf",
        "openapi: 3.1.0\npaths: {}\n---\nsecond: doc",
        "openapi: 3.1.0\npaths: " + "[" * 60 + "]" * 60,
        "openapi: 3.1.0\npaths: {}\nexample: [" + "1," * 50001 + "]",
        "[]",
    ],
    # pytest includes the case ID in PYTEST_CURRENT_TEST. Keep large data out of it.
    ids=[
        "duplicate-key", "alias", "custom-tag", "infinity",
        "multiple-documents", "deep-nesting", "too-many-items", "non-mapping",
    ],
)
def test_bad_yaml_is_safely_rejected(tmp_path: Path, text: str) -> None:
    path = tmp_path / "spec.yml"
    path.write_text(text, encoding="utf-8")
    with pytest.raises(InputError):
        read_contract(path)


@pytest.mark.parametrize(
    "ref",
    [
        "https://service.invalid/other.json",
        "file:///system",
        "../data",
        "#/components/responses/OK",
        "#/components/responses/absent",
        None,
    ],
)
def test_references_do_not_escape_or_loop(tmp_path: Path, ref: str | None) -> None:
    spec = _doc()
    spec["components"]["responses"]["OK"] = {"$ref": ref}
    with pytest.raises(InputError):
        _check(tmp_path, spec, _entry())


@pytest.mark.parametrize(
    "change",
    [
        {"servers": [{"url": "//bad"}]},
        {"servers": [{"url": "https://{region}.example"}]},
        {"openapi": "2.0"},
        {"paths": []},
        {"paths": {"/empty": {}}},
        {"paths": {"/test": {"get": {"responses": {}}}}},
        {"paths": {"/test": {"get": {"responses": {"invalid": {}}}}}},
        {"paths": {"/test": {"get": {"servers": [], "responses": {"default": {}}}}}},
        {"paths": {"/path/prefix{var}": {"get": {"responses": {"200": {}}}}}},
        {"paths": {"/{id}": {}, "/{name}": {}}},
    ],
)
def test_bad_contract(tmp_path: Path, change: dict[str, Any]) -> None:
    with pytest.raises(InputError):
        _check(tmp_path, _doc() | change, _entry())


@pytest.mark.parametrize("status,expected", [(200, 0), (400, 1), (0, 1)])
def test_cli_status_and_privacy(tmp_path: Path, status: int, expected: int) -> None:
    spec = _doc()
    spec["components"]["schemas"]["Record"]["properties"][SECRET] = {"type": "string"}
    entry = _entry("/records/" + SECRET, status, json.dumps({"count": 1, SECRET: SECRET}))
    contract, har = _write(tmp_path, spec, [entry])
    folder = tmp_path / "output"
    args = ["review", "--har", str(har), "--openapi", str(contract)]
    run = runner.invoke(app, args + ["--strict-contract", "--json", "--save", str(folder)])
    assert run.exit_code == expected, run.output
    assert SECRET not in run.output
    report = json.loads(run.stdout)
    assert report == json.loads((folder / "review.json").read_text())
    assert SECRET not in (folder / "review.html").read_text(encoding="utf-8")
    printed = runner.invoke(app, args + ["--compare", str(folder / "review.json")])
    assert printed.exit_code == 0 and "API response contract" in printed.stdout
    assert SECRET not in printed.output
    assert "API mismatch count" in printed.stdout


def test_strict_mode_requires_matching_entries(tmp_path: Path) -> None:
    spec, har = _write(tmp_path, _doc(), [_entry("/ignored")])
    opts = ["review", "--strict-contract"]
    run = runner.invoke(app, opts + ["--har", str(har), "--openapi", str(spec)])
    assert run.exit_code == 1 and "No entries matched" in run.output
    for extra in ([], ["--openapi", str(spec)], ["--demo", "--openapi", str(spec)]):
        assert runner.invoke(app, opts + extra).exit_code == 2


def test_invalid_document_does_not_log_values_or_write_output(tmp_path: Path) -> None:
    spec = tmp_path / (SECRET + ".yaml")
    spec.write_text("openapi: 3.1.0\ninfo: [" + SECRET, encoding="utf-8")
    folder = tmp_path / "unused"
    result = runner.invoke(
        app,
        [
            "review",
            "--har",
            str(DEMO_DIR / "visit.har"),
            "--openapi",
            str(spec),
            "--save",
            str(folder),
        ],
    )
    assert result.exit_code == 2 and SECRET not in result.output and not folder.exists()


def test_entry_limit_keeps_totals(tmp_path: Path) -> None:
    result = _check(tmp_path, _doc(), *[_entry(status=401) for _ in range(25)])
    assert len(result["examples"]) == 20
    assert result["examples"][-1]["entry"] == 20
    assert result["mismatches"] == 25 and result["incomplete"] == 0


def test_review_ignores_workspace_configuration(monkeypatch: pytest.MonkeyPatch) -> None:
    from qytrace.cli import launcher

    def fail() -> None:
        pytest.fail("Offline review should not read workspace credentials")

    monkeypatch.setattr(launcher, "load_settings", fail)
    run = runner.invoke(app, ["review", "--demo"])
    assert run.exit_code == 0
    assert "HTTP 401" in run.output


def test_unsupported_schema_does_not_claim_success(tmp_path: Path) -> None:
    doc = _doc()
    doc["components"]["schemas"]["Record"]["oneOf"] = []
    result = _check(tmp_path, doc, _entry())
    assert result["incomplete"] == 1 and result["consistent"] == 0
    assert result["examples"][0]["outcome"] == "incomplete"


def test_malformed_tag_errors_are_sanitized(tmp_path: Path) -> None:
    path = tmp_path / "spec.yaml"
    path.write_text("value: !!bool " + SECRET, encoding="utf-8")
    with pytest.raises(InputError) as error:
        read_contract(path)
    assert SECRET not in str(error.value)
