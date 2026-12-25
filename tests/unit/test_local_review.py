"""Only synthetic local input. No service, live target, installed scanner or credentials."""

from __future__ import annotations

import json
import os
import socket
import subprocess
from pathlib import Path
from typing import Any

import pytest
import typer
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from typer.testing import CliRunner

from qytrace.cli import app
from qytrace.review import DEMO_DIR, DEMO_TIME, InputError, review
from qytrace.review.browser import review_har
from qytrace.review.files import instant
from qytrace.review.output import html_report, save, sections

CHAIN = DEMO_DIR / "chain.crt"
ROOT = DEMO_DIR / "root.crt"
HAR = DEMO_DIR / "visit.har"
EVENTS = DEMO_DIR / "events.json"
SECRET = "NEVER_save_this_692"
runner = CliRunner()


def _write(path: Path, obj: Any) -> Path:
    path.write_text(json.dumps(obj), encoding="utf-8")
    return path


def _entry(status: int = 200) -> dict[str, Any]:
    return {
        "request": {
            "url": f"https://{SECRET}:{SECRET}@{SECRET}.example/path?api_key={SECRET}",
            "headers": [{"name": "Authorization", "value": SECRET}],
            "postData": {"text": SECRET},
        },
        "response": {
            "status": status,
            "statusText": SECRET,
            "httpVersion": SECRET,
            "headers": [
                {
                    "name": "Set-Cookie",
                    "value": f"user={SECRET}; Secure; HttpOnly; SameSite=Lax; Path=/; Secure",
                },
                {"name": "Content-Security-Policy-Report-Only", "value": SECRET},
                {"name": "content-security-policy", "value": SECRET},
                {"name": "CONTENT-SECURITY-POLICY", "value": SECRET},
                {"name": SECRET, "value": SECRET},
            ],
            "content": {"text": SECRET},
            "_securityDetails": {"protocol": SECRET},
        },
        "_resourceType": SECRET,
        "time": -1,
        "comment": SECRET,
    }


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def reject(*args: object, **kwargs: object) -> None:
        pytest.fail("Local review attempted network access or an external tool")

    for item in ("getaddrinfo", "create_connection"):
        monkeypatch.setattr(socket, item, reject)
    monkeypatch.setattr(socket.socket, "connect", reject)
    monkeypatch.setattr(subprocess, "Popen", reject)


def test_integrated_demo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    result = runner.invoke(app, ["review", "--demo"])
    assert result.exit_code == 0, result.output
    assert "SYNTHETIC DEMO" in result.output
    assert "verified" in result.output
    assert "HTTP 401" in result.output
    assert list(tmp_path.iterdir()) == []


def test_demo_output_and_private_files(tmp_path: Path) -> None:
    path = tmp_path / "session"
    result = runner.invoke(app, ["review", "--json", "--demo", "--save", str(path)])
    assert result.exit_code == 0, result.output
    report = json.loads(result.stdout)
    assert report == json.loads((path / "review.json").read_text())
    assert len(report["certificate"]["verified_path"]) == 3
    assert report["traffic"]["xhr_fetch_requests"] == 2
    assert report["traffic"]["p95_ms"] == 62
    assert report["traffic"]["tls_observations"] == {"TLS 1.3": 3}
    assert report["browser"]["events"] == {"cookie_blocked": 1}
    page = (path / "review.html").read_text(encoding="utf-8")
    assert "Synthetic demo" in page and "Causation is unknown" in page
    assert "Content-Security-Policy" in page and "<script" not in page
    if os.name == "posix":
        for item in [path, *path.iterdir()]:
            assert item.stat().st_mode & 0o077 == 0
    with pytest.raises(InputError, match="exists"):
        save(report, path)
    assert (path / "review.html").read_text(encoding="utf-8") == page


def test_dates_and_names_are_separate_from_trust() -> None:
    minimal = review(cert=CHAIN, at=DEMO_TIME)["certificate"]
    assert minimal["trust"] == "not_checked"
    assert minimal["validity"] == "in_window"
    assert minimal["days_left"] == 30
    assert len(minimal["sha256"]) == len(minimal["key_sha256"]) == 64
    assert "subject_cn" not in minimal and "issuer_cn" not in minimal
    assert minimal["dns_name_count"] == 1
    assert minimal["key_usage"] == ["digital_signature"]
    named = review(cert=CHAIN, name="demo.example", roots=ROOT, at=DEMO_TIME, show_names=True)
    assert named["certificate"]["trust"] == "verified"
    assert named["certificate"]["subject_cn"] == "demo.example"
    assert named["certificate"]["issuer_cn"] == "QYTrace Demo Intermediate"
    assert named["certificate"]["verified_path"][-1]["subject_cn"] == "QYTrace Demo Root"
    assert "QYTrace Demo Root" in html_report(named)


@pytest.mark.parametrize("name", ["wrong.example", "127.0.0.1", "::1"])
def test_name_mismatch_not_verified(name: str) -> None:
    result = review(cert=CHAIN, name=name, roots=ROOT, at=DEMO_TIME)
    assert result["certificate"]["trust"] == "not_verified"
    assert result["certificate"]["verified_path"] == []
    assert "Could not verify" in result["notes"][0]


@pytest.mark.parametrize(
    "at,expected",
    [
        ("2024-12-31T23:59:59Z", "not_yet_valid"),
        ("2025-01-01T00:00:00Z", "in_window"),
        ("2027-01-01T02:00:00+02:00", "in_window"),
        ("2027-01-01T02:00:01+02:00", "expired"),
    ],
)
def test_time_boundaries(at: str, expected: str) -> None:
    data = review(cert=CHAIN, at=at)["certificate"]
    assert data["validity"] == expected
    assert instant(at).utcoffset().total_seconds() == 0


def test_der_and_missing_intermediate(tmp_path: Path) -> None:
    certs = x509.load_pem_x509_certificates(CHAIN.read_bytes())
    leaf = tmp_path / "leaf.der"
    leaf.write_bytes(certs[0].public_bytes(Encoding.DER))
    result = review(cert=leaf, name="demo.example", roots=ROOT, at=DEMO_TIME)
    assert result["certificate"]["trust"] == "not_verified"
    assert result["certificate"]["sha256"] == review(demo=True)["certificate"]["sha256"]
    assert not result["certificate"]["supplied_chain"]


def test_bundled_root_is_never_implicitly_trusted(tmp_path: Path) -> None:
    bundle = tmp_path / "chain-and-root.crt"
    bundle.write_bytes(CHAIN.read_bytes() + ROOT.read_bytes())
    cert = review(cert=bundle, name="demo.example", at=DEMO_TIME)["certificate"]
    assert cert["trust"] == "not_verified"
    assert cert["trust_source"].startswith("certifi")


def test_untrusted_markup_is_text_only() -> None:
    report = review(demo=True)
    report["certificate"]["subject_cn"] = "<script>alert(22)</script>"
    report["certificate"]["issuer_cn"] = "<img src='unsafe'>"
    out = html_report(report)
    assert "<script>" not in out and "<img" not in out
    assert "&lt;script&gt;" in out


def test_secrets_drop_before_serialization(tmp_path: Path) -> None:
    har = _write(tmp_path / "private.har", {"log": {"entries": [_entry(401)]}})
    events = _write(
        tmp_path / "events", {"events": [{"kind": "cookie_blocked", "entry": 1, "text": SECRET}]}
    )
    report = review(har=har, events=events)
    assert SECRET not in json.dumps(report)
    assert SECRET not in html_report(report)
    assert SECRET not in str(list(sections(report)))
    assert report["traffic"]["xhr_fetch_requests"] is None
    assert report["traffic"]["timed_requests"] == 0
    assert report["policies"]["cookie_attributes"] == {
        "secure": 1,
        "httponly": 1,
        "path": 1,
        "samesite": 1,
    }
    assert report["policies"]["observed"] == {"CSP": 1, "CSP (report only)": 1}
    run = runner.invoke(app, ["review", "--har", str(har), "--events", str(events)])
    assert run.exit_code == 0 and SECRET not in run.output


def test_schemes_are_counted_without_exporting_private_data() -> None:
    entries = []
    for scheme in ("HTTPS", "http", "ws", "Wss", "file", "http+custom"):
        entry = _entry()
        entry["request"]["url"] = f"{scheme}://{SECRET}/?token={SECRET}"
        entries.append(entry)
    result = review_har({"log": {"entries": entries}})
    assert result["traffic"]["schemes"] == {"https": 1, "http": 1, "ws": 1, "wss": 1, "other": 2}
    assert SECRET not in json.dumps(result)


def test_status_zero_and_events_are_not_server_errors() -> None:
    entry = _entry(0)
    entry["response"].pop("headers")
    issue = {"kind": "cors_error", "entry": 1}
    report = review_har({"log": {"entries": [entry]}}, {"events": [issue, issue]})
    assert report["traffic"]["no_http_status"] == 1 and not report["traffic"]["http_errors"]
    assert report["browser"]["events"] == {"cors_error": 1}
    assert "no HTTP response status" in report["notes"][0]


def test_empty_har_is_not_all_clear() -> None:
    data = review_har({"log": {"entries": []}})
    assert data["traffic"]["mean_ms"] is None
    assert not data["browser"]["annotations_supplied"]
    assert any("unknown" in x for x in data["notes"])


def test_compare_and_missing_coverage(tmp_path: Path) -> None:
    prev = review(cert=CHAIN, har=HAR, at=DEMO_TIME, events=EVENTS)
    prev["certificate"]["trust"] = SECRET
    base = _write(tmp_path / "previous.json", prev)
    result = review(cert=CHAIN, har=HAR, at="2028-01-01T00:00:00Z", compare=base)
    changes = result["comparison"]
    assert changes["Certificate"] == "unchanged" and changes["Validity"] == "changed"
    assert "Event counts" not in changes and "Reported permissions" not in changes
    assert SECRET not in json.dumps(result)
    assert "Compared with previous" in html_report(result)


@pytest.mark.parametrize("previous", [{"schema": "unknown"}, review(demo=True), review(cert=CHAIN)])
def test_bad_baseline(tmp_path: Path, previous: dict[str, Any]) -> None:
    with pytest.raises(InputError):
        review(har=HAR, compare=_write(tmp_path / "baseline.json", previous))


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"demo": True, "har": HAR},
        {"events": EVENTS, "cert": CHAIN},
        {"har": HAR, "name": "demo.example"},
        {"cert": CHAIN, "roots": ROOT},
        {"cert": CHAIN, "name": ""},
        {"cert": CHAIN, "name": "https://demo.example/path"},
        {"cert": CHAIN, "at": "2026-01-01"},
        {"cert": CHAIN, "at": "bad"},
        {"cert": HAR},
        {"har": ROOT},
        {"har": DEMO_DIR},
        {"har": Path("//somehost/share/ignored.har")},
    ],
)
def test_invalid_inputs(args: dict[str, Any]) -> None:
    with pytest.raises(InputError):
        review(**args)


@pytest.mark.parametrize(
    "value", [b'{"log":[],"log":{}}', b'{"a": NaN}', b"[]", b"{", b'["' + b"x" * 1024**2 + b'"]'],
    ids=["duplicate-key", "nan", "non-object", "truncated-json", "oversized-sidecar"],
)
def test_bad_sidecar(tmp_path: Path, value: bytes) -> None:
    path = tmp_path / "test"
    path.write_bytes(value)
    with pytest.raises(InputError):
        review(har=HAR, events=path)


@pytest.mark.parametrize(
    "events",
    [
        {"events": "bad"},
        {"permissions": {"location": "blocked"}},
        {"events": [1]},
        {"events": [{"entry": 1, "kind": SECRET}]},
        {"events": [{"entry": 4, "kind": "cookie_blocked"}]},
        {"events": [{"entry": True, "kind": "cookie_blocked"}]},
    ],
)
def test_bad_events_refused(tmp_path: Path, events: dict[str, Any]) -> None:
    with pytest.raises(InputError):
        review(har=HAR, events=_write(tmp_path / "events", events))


@pytest.mark.parametrize(
    "entry",
    [
        None,
        {},
        {"request": {}, "response": {}},
        _entry(-1),
        _entry(700),
        _entry(True),
        _entry() | {"response": {"status": 200, "headers": [None]}},
    ],
)
def test_malformed_har(entry: Any) -> None:
    with pytest.raises(InputError):
        review_har({"log": {"entries": [entry]}})


def test_private_key_block_rejected(tmp_path: Path) -> None:
    cert = tmp_path / "mixed.pem"
    cert.write_bytes(CHAIN.read_bytes() + b"\n-----BEGIN PRIVATE KEY-----\nNEVER_save_this_692")
    out = runner.invoke(app, ["review", "--cert", str(cert), "--json"])
    assert out.exit_code == 2 and SECRET not in out.output and "public certificates" in out.output


def test_launcher(monkeypatch: pytest.MonkeyPatch) -> None:
    from qytrace.cli import launcher

    ran = []
    monkeypatch.setattr(launcher, "interactive_review", lambda: ran.append(True))
    assert launcher._dispatch_choice("w", [])
    assert ran == [True]


def test_cancel_review_returns_to_menu(monkeypatch: pytest.MonkeyPatch) -> None:
    from qytrace.cli import launcher

    def cancel(*args: object, **kwargs: object) -> None:
        raise typer.Abort()

    monkeypatch.setattr(typer, "prompt", cancel)
    assert launcher._dispatch_choice("w", [])
