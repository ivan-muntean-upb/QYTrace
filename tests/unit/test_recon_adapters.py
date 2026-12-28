"""The adapters of deep-recon and of the leak and look-alike checks (offline)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from qytrace.exceptions import ParseError
from qytrace.manager.registry import load_registry
from qytrace.pipeline.schemas import CANDIDATE, TrufflehogResult, validate_record
from qytrace.plugin import ToolContext
from qytrace.report import html_report
from qytrace.tools import adapter_for

_REGISTRY = load_registry(Path(__file__).resolve().parents[2] / "registry.yaml")
_KEY = "AKIA" + "Q" * 16


def _command(name: str, **context: object) -> list[str]:
    tool = adapter_for(_REGISTRY.require(name), Path(f"/bin/{name}"))
    return tool.build_cmd(ToolContext(**context))  # type: ignore[arg-type]


@pytest.mark.parametrize("name", ["katana", "urlfinder", "alterx", "dnsx"])
def test_a_list_of_targets_is_passed_as_a_file(name: str, tmp_path: Path) -> None:
    hosts = tmp_path / "hosts"
    command = _command(name, input_file=hosts)
    assert command[-1] == str(hosts) and command[-2] in ("-list", "-l")
    assert "-disable-update-check" in command


def test_katana_stays_on_the_host_it_was_given() -> None:
    command = _command("katana", target="https://a.example.com")
    assert command[command.index("-field-scope") + 1] == "fqdn"
    assert "-crawl-duration" in command


def test_dnsx_ignores_a_domain_that_answers_for_every_name() -> None:
    assert "-auto-wildcard" in _command("dnsx", target="a.example.com")


def test_the_host_tools_take_a_url() -> None:
    for name in ("urlfinder", "alterx", "dnsx"):
        assert _command(name, target="https://a.example.com:8443/x")[-1] == "a.example.com"


def test_a_guess_and_an_archived_address_are_candidates() -> None:
    alterx = adapter_for(_REGISTRY.require("alterx"), Path("/bin/alterx"))
    guess = alterx.parse_line("API-dev.example.com\n", 1)
    old = validate_record("urlfinder", json.dumps({"url": "https://example.com/a", "source": "waybackarchive"}), 1)
    assert (guess.target, guess.kind) == ("api-dev.example.com", CANDIDATE)
    assert (old.target, old.kind) == ("https://example.com/a", CANDIDATE)
    with pytest.raises(ParseError):
        alterx.parse_line("[INF] Generated 5 permutations", 2)


def test_a_host_is_shown_by_its_front_page() -> None:
    pages = [("https://a.example.com", "Shop"), ("https://a.example.com/old?x=/", "Old sale")]
    for order in (pages, pages[::-1]):
        records = [validate_record("httpx", json.dumps({"url": url, "title": title}), 1) for url, title in order]
        (host,) = html_report._hosts(records)
        assert host.title == "Shop" and host.live


def test_katana_and_dnsx_records() -> None:
    line = {"request": {"method": "GET", "endpoint": "http://h/api", "tag": "js", "source": "http://h/app.js"},
            "response": {"status_code": 404}}
    page = validate_record("katana", json.dumps(line), 1)
    assert (page.kind, page.target) == ("url", "http://h/api")
    assert page.as_dict()["found_on"] == "http://h/app.js" and page.as_dict()["status_code"] == 404
    host = validate_record("dnsx", json.dumps({"host": "a.example.com", "cname": ["b.example.net"]}), 1)
    assert (host.kind, host.target) == ("host", "a.example.com")
    with pytest.raises(ParseError):
        validate_record("katana", json.dumps({"error": "timeout"}), 1)


class TestTrufflehog:
    @pytest.mark.parametrize(
        ("target", "source"),
        [
            ("https://github.com/acme", ["github", "--org=acme"]),
            ("github.com/acme/app.git", ["github", "--repo=https://github.com/acme/app"]),
            (".", ["filesystem", "."]),
        ],
    )
    def test_the_target_says_where_to_look(self, target: str, source: list[str]) -> None:
        assert _command("trufflehog", target=target)[1:3] == source

    def test_a_found_key_is_not_tried_unless_the_registry_says_so(self) -> None:
        assert "--no-verification" in _command("trufflehog", target=".")

    def test_another_target_is_refused_before_anything_runs(self) -> None:
        adapter = type(adapter_for(_REGISTRY.require("trufflehog"), Path("/bin/trufflehog")))
        with pytest.raises(ValueError, match="GitHub address"):
            adapter.validate_target("https://example.com")

    @staticmethod
    def _line() -> str:
        return json.dumps({
            "SourceMetadata": {"Data": {"Github": {
                "link": "https://github.com/acme/app/blob/c0ffee/a.py#L3", "repository": "https://github.com/acme/app.git",
                "commit": "c0ffee", "email": "dev <dev@example.com>", "file": "a.py", "timestamp": "2026-01-01", "line": 3,
            }}},
            "DetectorName": "AWS", "Verified": False, "Raw": _KEY, "RawV2": f"{_KEY}:s3cr3t", "Redacted": _KEY,
            "SecretParts": {"access_key_id": _KEY}, "ExtraData": {"resource_type": "Access key"},
        })

    def test_the_key_is_in_no_field_of_the_record(self) -> None:
        trufflehog = adapter_for(_REGISTRY.require("trufflehog"), Path("/bin/trufflehog"))
        record = trufflehog.parse_line(self._line(), 1)
        assert isinstance(record, TrufflehogResult)
        assert _KEY not in json.dumps(record.as_dict()) and "s3cr3t" not in json.dumps(record.as_dict())
        assert (record.kind, record.rule_id, record.line, record.commit) == ("secret", "AWS", "3", "c0ffee")
        assert record.file_path == "https://github.com/acme/app/a.py" and record.target.endswith("#L3")

    def test_show_secrets_keeps_it(self) -> None:
        trufflehog = adapter_for(_REGISTRY.require("trufflehog"), Path("/bin/trufflehog"))
        trufflehog.redact_secrets = False
        assert trufflehog.parse_line(self._line(), 1).as_dict()["secret"] == _KEY

    def test_a_broken_line_is_not_quoted_in_the_error(self) -> None:
        with pytest.raises(ParseError) as caught:
            validate_record("trufflehog", f'{{"Raw": "{_KEY}"', 1)
        assert _KEY not in str(caught.value) and caught.value.__cause__ is None


class TestDnstwist:
    _ROWS = [
        {"fuzzer": "*original", "domain": "example.com", "dns_a": ["192.0.2.1"]},
        {"fuzzer": "homoglyph", "domain": "examp1e.com", "dns_a": ["192.0.2.2"], "dns_mx": ["mx.examp1e.com"]},
        {"fuzzer": "omission", "domain": "exmple.com", "dns_a": ["192.0.2.3"], "dns_mx": ["!ServFail"]},
    ]

    def test_a_look_alike_with_mail_ranks_higher(self) -> None:
        dnstwist = adapter_for(_REGISTRY.require("dnstwist"), Path("/bin/dnstwist"))
        mail, parked = dnstwist.parse_output(json.dumps(self._ROWS))
        assert (mail.target, mail.severity) == ("examp1e.com", "low")  # type: ignore[attr-defined]
        assert (parked.target, parked.severity) == ("exmple.com", "info")  # type: ignore[attr-defined]
        assert {mail.kind, parked.kind} == {"vuln"}

    def test_a_dead_dns_is_an_error_not_a_clean_result(self) -> None:
        dnstwist = adapter_for(_REGISTRY.require("dnstwist"), Path("/bin/dnstwist"))
        failed = [{**row, "dns_a": ["!ServFail"], "dns_mx": []} for row in self._ROWS]
        for rows in ([], failed, self._ROWS[1:]):
            with pytest.raises(ParseError, match="DNS"):
                dnstwist.parse_output(json.dumps(rows))
        with pytest.raises(ParseError, match="DNS"):  # what it prints for a name that is not registered
            dnstwist.parse_output("")
        assert dnstwist.parse_output(json.dumps(self._ROWS[:1])) == []

    def test_only_registered_names_are_asked_for(self) -> None:
        command = _command("dnstwist", target="https://example.com/shop")
        assert "--registered" in command and command[-1] == "example.com"
        with pytest.raises(ParseError):
            adapter_for(_REGISTRY.require("dnstwist"), Path("/bin/dnstwist")).parse_output("Traceback …")
