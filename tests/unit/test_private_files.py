"""Defensive checks on local files. All data is synthetic and stays in tmp_path."""

from __future__ import annotations

import csv
import io
import logging
import os
from pathlib import Path

import pytest

from qytrace import _files, vt
from qytrace.exceptions import ContextStoreError
from qytrace.logging import _PrivateLog
from qytrace.pipeline.context import SessionContext
from qytrace.pipeline.engine import PipelineResult
from qytrace.report import generate_html_report, generate_json_report
from qytrace.report.csv_report import to_csv
from qytrace.review import InputError, review


def _private(path: Path) -> None:
    assert path.exists()
    if os.name == "posix":
        assert path.stat().st_mode & 0o077 == 0


@pytest.mark.parametrize(
    "name",
    [
        "",
        ".",
        "..",
        "  ",
        "../escape",
        "/x",
        "a\\b",
        "C:x",
        "a:b",
        "a\n",
        "aux.log",
        "com1",
        "abc.",
    ],
)
def test_session_names(name: str, tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        SessionContext(tmp_path, name)
    if name:
        for generate in (generate_html_report, generate_json_report):
            with pytest.raises(ValueError):
                generate(PipelineResult(), reports_dir=tmp_path, session_id=name)
    assert not list(tmp_path.iterdir())


def test_settings_are_private_and_reject_multiline_values(tmp_path: Path) -> None:
    path = tmp_path / ".env"
    path.write_bytes(b"OTHER=value\r\n")
    vt._persist_to_env(path, "DUMMY")
    _private(path)
    before = path.read_bytes()
    assert before.startswith(b"OTHER=value\r\n")
    for secret in ("two\nextra=1", "bad\rvalue", "bad\\g"):
        vt._persist_to_env(path, secret)
        assert path.read_bytes() == before


def test_prompt_suppresses_echo_and_aborts_on_missing_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(vt, "resolve_api_key", lambda *a, **k: None)
    monkeypatch.setattr(vt.getpass, "getpass", lambda _: "DUMMY")
    assert vt.resolve_or_prompt(interactive=True) == "DUMMY"

    def unavailable(_: str) -> str:
        raise vt.getpass.GetPassWarning()

    monkeypatch.setattr(vt.getpass, "getpass", unavailable)
    assert vt.resolve_or_prompt(interactive=True) is None


def test_reports_and_log_rotation_are_private(tmp_path: Path) -> None:
    for generate in (generate_html_report, generate_json_report):
        target = generate(PipelineResult(), reports_dir=tmp_path, session_id="run")
        _private(target)
        _private(target.parent)
    with SessionContext(tmp_path, "run") as session:
        session.append_raw("status", "ok")
        _private(tmp_path / "run/status.jsonl")
    log = tmp_path / "run.log"
    handler = _PrivateLog(log, maxBytes=64, backupCount=1, encoding="utf-8")
    try:
        handler.emit(logging.LogRecord("test", 20, "", 0, "hello", (), None))
        handler.doRollover()
        _private(log)
        _private(tmp_path / "run.log.1")
    finally:
        handler.close()


def test_failed_replacement_preserves_old_data(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "export.csv"
    path.write_bytes(b"first")

    def fail(source: str, target: Path) -> None:
        _private(Path(source))
        raise OSError("Temporary storage problem")

    monkeypatch.setattr(os, "replace", fail)
    with pytest.raises(OSError):
        _files.write_private(path, "second")
    assert list(tmp_path.iterdir()) == [path]
    assert path.read_bytes() == b"first"


def _symlink(link: Path, target: Path) -> None:
    try:
        link.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as exc:
        if os.name == "nt" and getattr(exc, "winerror", 0) == 1314:
            pytest.skip("This Windows account cannot create symbolic links")
        raise


def test_no_writes_through_links(tmp_path: Path) -> None:
    outside = tmp_path / "original"
    outside.write_bytes(b"unchanged")
    link = tmp_path / ".env"
    _symlink(link, outside)
    with pytest.raises(OSError):
        _files.write_private(link, "other")
    with pytest.raises(InputError):
        review(har=link)
    vt._persist_to_env(link, "DUMMY")
    with SessionContext(tmp_path, "s") as store:
        _symlink(tmp_path / "s/records.jsonl", outside)
        with pytest.raises(ContextStoreError):
            store.append_raw("records", "test")
    _symlink(tmp_path / "redirect", tmp_path / "s")
    with pytest.raises(ValueError):
        SessionContext(tmp_path, "redirect")
    assert link.is_symlink() and outside.read_bytes() == b"unchanged"


def test_reject_hardlinked_outputs(tmp_path: Path) -> None:
    path = tmp_path / "file"
    path.write_bytes(b"original")
    alias = tmp_path / "second"
    alias.hardlink_to(path)
    with pytest.raises(OSError):
        _files.write_private(alias, "other")
    with pytest.raises(OSError):
        _files.append_private(alias)
    assert path.read_bytes() == b"original"


@pytest.mark.parametrize(
    "value", ["=1+2", " +123", "\t-42", "\ufeff@item", "  ＝1", "\ntext", "\rtext"]
)
def test_csv_formulas_are_treated_as_text(value: str) -> None:
    record = dict.fromkeys(["tool", "kind", "severity", "target", "description"], value)
    text = to_csv({"records": [record]})
    (row,) = csv.DictReader(io.StringIO(text, newline=""))
    for field in ("tool", "kind", "severity", "target", "detail"):
        assert row[field][0] in ("\t", "'")
        assert row[field][1:] == value
    assert record["description"] == value
