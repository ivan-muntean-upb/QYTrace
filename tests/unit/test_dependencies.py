"""Read-only dependency checks with isolated files, no downloads or external tools."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import pytest
from typer.testing import CliRunner

from qytrace.cli import app
from qytrace.cli.dependencies import _load
from qytrace.exceptions import (
    ArchiveSafetyError,
    ChecksumError,
    DownloadError,
    MissingPackageExecutableError,
    ToolNotFoundError,
    UnusableExecutableError,
)
from qytrace.manager import ToolManager
from qytrace.manager.diagnostics import failure_code, last_failure, record_result
from qytrace.manager.packages import FormatError, inspect_package

runner = CliRunner()


@pytest.fixture
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("QYTRACE_ROOT_DIR", str(tmp_path))
    monkeypatch.setenv("QYTRACE_ANIMATIONS", "false")
    monkeypatch.setenv("QYTRACE_LOG_TO_FILE", "false")
    (tmp_path / "registry.yaml").write_text(
        "sample:\n  repo: demo/sample\n  binary: sample\n  check_deps: [localdemo, no-such-system-fixture]\n"
        "localdemo:\n  source: local\n  binary: localdemo\n  path: localdemo\n"
    )
    return tmp_path


def test_read_only_inventory(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(*args: object, **kwargs: object) -> None:
        pytest.fail("A diagnostic must not run or install anything")

    monkeypatch.setattr(ToolManager, "install", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    (workspace / "localdemo").write_bytes(b"#!fixture")
    (workspace / "localdemo").chmod(0o755)
    monkeypatch.setenv("QYTRACE_GITHUB_TOKEN", "sensitive-test-string")
    report = runner.invoke(app, ["deps", "--json"])
    assert report.exit_code == 0, report.output
    assert str(workspace) not in report.output and "sensitive-test-string" not in report.output
    data = json.loads(report.stdout)
    assert data["schema"] == "qytrace.dependencies/1"
    tools = {item["name"]: item for item in data["tools"]}
    assert tools["localdemo"]["used_by"] == ["sample"]
    assert tools["localdemo"]["source"] == "local"
    assert tools["localdemo"]["state"] == "ready"
    assert tools["sample"]["source"] == "GitHub"
    assert tools["sample"]["state"] == "missing"
    assert any(
        r["name"] == "no-such-system-fixture" and r["used_by"] == ["sample"] for r in data["system"]
    )
    assert any(r["name"] == "Python" and r["state"] == "ready" for r in data["system"])
    assert any(r["name"] == "typer" for r in data["libraries"])
    issues = json.loads(runner.invoke(app, ["deps", "--issues", "--json"]).stdout)
    assert [r["name"] for r in issues["tools"]] == ["sample"]
    assert not (workspace / "tools_bin").exists()


def test_menu_navigation_and_inspect(workspace: Path) -> None:
    package = workspace / "my local image.dmg"
    package.write_bytes(b"sample" + b"koly" + bytes(508))
    result = runner.invoke(app, [], input=f'd\nf\nr\np\np\na\n\n1\n\ni\n"{package}"\n\n\nq\n')
    assert result.exit_code == 0, (result.output[-500:], result.exception)
    for label in (
        "Dependencies",
        "Issues only",
        "Python packages",
        "Archive extraction",
        "Identification only",
        "Used by",
        "DMG (UDIF)",
        "Goodbye",
    ):
        assert label in result.output, label
    assert result.output.count("Select tool or action") == 2
    assert package.read_bytes() == b"sample" + b"koly" + bytes(508)


def test_refresh_reads_disk_again(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from qytrace.cli import dependencies

    reads = []

    def loader():
        snapshot = _load()
        reads.append(snapshot.tools[0].state)
        (workspace / "localdemo").write_bytes(b"#!fixture")
        (workspace / "localdemo").chmod(0o755)
        return snapshot

    monkeypatch.setattr(dependencies, "_load", loader)
    result = runner.invoke(app, [], input="deps\nwrong\nf\nr\nq\nq\n")
    assert result.exit_code == 0, result.output[-500:]
    assert "Choose a row number" in result.output
    assert reads == ["missing", "ready"]


def test_record_states(workspace: Path) -> None:
    tools = workspace / "tools_bin"
    tools.mkdir()
    record = tools / ".sample.install.json"
    record.write_text("{}")
    assert _load().tools[-1].reason == "Install recorded, file absent"
    sample = tools / "sample"
    sample.write_bytes(b"#!fixture")
    if os.name == "posix":
        assert _load().tools[-1].state == "blocked"
    sample.chmod(0o755)
    record.write_text("invalid")
    assert _load().tools[-1].state == "review"
    record.write_text('{"arch":"wrong"}')
    assert _load().tools[-1].reason == "Record for another platform"
    record.write_text('{"binary":"unknown"}')
    assert _load().tools[-1].reason == "Record points elsewhere"
    record.write_text('{"version":"1.0.1"}')
    assert _load().tools[-1].version == "1.0.1"


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (ChecksumError("secret"), "checksum"),
        (ArchiveSafetyError("unsafe"), "unsafe"),
        (FormatError("unsupported"), "format"),
        (ToolNotFoundError("missing"), "lookup_missing"),
        (ToolNotFoundError("could not be read or run"), "lookup_missing"),
        (MissingPackageExecutableError("private path"), "package_missing"),
        (UnusableExecutableError("private path"), "unusable"),
        (DownloadError("corrupt archive sample"), "corrupt"),
        (PermissionError("unreadable"), "permissions"),
        (OSError("other"), "storage"),
    ],
)
def test_failure_codes(tmp_path: Path, error: Exception, code: str) -> None:
    assert failure_code(error) == code
    record_result(tmp_path, "sample", error)
    (path,) = tmp_path.glob("last-install-*")
    assert path.read_text() == code
    assert last_failure(tmp_path, "sample")
    path.write_text("unrecognized")
    assert not last_failure(tmp_path, "sample")
    record_result(tmp_path, "sample", None)
    assert not path.exists()


def test_old_failure_keeps_the_unknown_stage(workspace: Path) -> None:
    cache = workspace / ".cache" / "qytrace"
    record_result(cache, "sample", ToolNotFoundError("missing"))
    (path,) = cache.glob("last-install-*")
    path.write_text("contents")
    result = runner.invoke(app, ["deps", "--issues", "--json"])
    assert result.exit_code == 0
    sample = next(row for row in json.loads(result.stdout)["tools"] if row["name"] == "sample")
    assert "older record" in sample["previous_error"]
    assert "extraction" not in sample["previous_error"]
    assert path.read_text() == "contents"


def test_lookup_failure_does_not_claim_a_download(tmp_path: Path) -> None:
    from qytrace.manager.diagnostics import failure_message
    from qytrace.manager.verify import ensure_binary

    with pytest.raises(ToolNotFoundError) as failure:
        ensure_binary(tmp_path, "sample", None)
    assert failure_code(failure.value) == "lookup_missing"
    assert "GITHUB_TOKEN" not in str(failure.value)
    assert "extraction" not in failure_message(failure.value)
    record_result(tmp_path, "sample", failure.value)
    assert last_failure(tmp_path, "sample") == failure_message(failure.value)
    assert str(tmp_path) not in last_failure(tmp_path, "sample")


def test_failed_attempt_in_report(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def reject(*args: object, **kwargs: object) -> None:
        raise ChecksumError("sensitive-test-string")

    monkeypatch.setattr(ToolManager, "install", reject)
    result = runner.invoke(app, ["init", "sample"])
    assert result.exit_code == 1
    assert "sensitive-test-string" not in result.output
    assert "checksum" in result.output
    report = runner.invoke(app, ["deps", "--issues"])
    assert report.exit_code == 0
    assert "sensitive-test-string" not in report.output
    assert "checksum" in report.output
    assert "checksum" in _load().tools[-1].previous_error


@pytest.mark.parametrize(
    ("suffix", "content", "status"),
    [
        (".DMG", b"prefix" + b"koly" + bytes(508), "inspect only"),
        (".dmg", b"koly", "unknown"),
        (".pkg", b"xar!", "inspect only"),
        (".rar", b"Rar!\x1a\x07", "inspect only"),
        (".7z", b"7z\xbc\xaf\x27\x1c", "inspect only"),
        (".ZIP", b"PK\x03\x04", "recognized"),
        (".tar.gz", b"\x1f\x8b", "recognized"),
        (".tar", bytes(257) + b"ustar", "recognized"),
        (".txz", b"PK\x03\x04", "mismatch"),
        (".zip", b"koly" + bytes(508), "mismatch"),
        (".dat", b"PK\x03\x04", "unknown"),
        (".zip", b"", "empty"),
    ],
)
def test_local_file_inspection(tmp_path: Path, suffix: str, content: bytes, status: str) -> None:
    package = tmp_path / ("fixture" + suffix)
    package.write_bytes(content)
    assert inspect_package(package)[0] == status
    assert package.read_bytes() == content
    assert list(tmp_path.iterdir()) == [package]


def test_inspection_refuses_nonfiles(tmp_path: Path) -> None:
    with pytest.raises(OSError):
        inspect_package(tmp_path)
    if os.name == "posix":
        (tmp_path / "regular").touch()
        link = tmp_path / "link.zip"
        link.symlink_to(tmp_path / "regular")
        with pytest.raises(OSError):
            inspect_package(link)


def test_startup_detects_missing_dependency_before_prompting(workspace: Path) -> None:
    run = runner.invoke(app, [], input="1\nq\n")
    assert run.exit_code == 0, run.output[-500:]
    assert "/3 system" in run.output
    assert "Dependencies for details" in run.output
    assert "Target (" not in run.output


@pytest.mark.parametrize(
    ("status", "code"),
    [(401, "denied"), (403, "denied"), (404, "not_found"), (429, "rate"), (503, "server")],
)
def test_remote_error_privacy(status: int, code: str) -> None:
    import httpx

    from qytrace.manager.diagnostics import failure_message

    request = httpx.Request("GET", "https://example.test/private-fixture")
    response = httpx.Response(status, request=request)
    error = DownloadError("secret-response-body")
    error.__cause__ = httpx.HTTPStatusError("confidential", request=request, response=response)
    assert failure_code(error) == code
    message = failure_message(error)
    assert "HTTP" in message
    assert all(
        s not in message for s in ["private-fixture", "secret-response-body", "confidential"]
    )


def test_connection_and_storage_errors() -> None:
    import errno

    import httpx

    error = DownloadError("failed")
    for cause, code in [
        (httpx.ReadTimeout("x"), "timeout"),
        (httpx.ConnectError("x"), "offline"),
        (OSError(errno.ENOSPC, "secret"), "disk_full"),
        (PermissionError("x"), "permissions"),
    ]:
        error.__cause__ = cause
        assert failure_code(error) == code


@pytest.mark.skipif(os.name != "posix", reason="Finder escapes paths on macOS")
def test_escaped_path_from_iterm(workspace: Path) -> None:
    package = workspace / "inert file.pkg"
    package.write_bytes(b"xar!")
    escaped = str(package).replace(" ", "\\ ")
    run = runner.invoke(app, [], input=f"d\ni\n{escaped}\n\n\nq\n")
    assert run.exit_code == 0, run.output[-500:]
    assert "macOS package" in run.output
    assert "inspect only" in run.output


def test_custom_tools_dir_and_shell_hint(workspace: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("QYTRACE_TOOLS_DIR", "custom_folder")
    result = runner.invoke(app, [], input="qytrace status\n./qytrace deps\n1\n\n\nq\n")
    assert result.exit_code == 0
    assert "This is the menu." in result.output
    assert "custom_folder" in result.output
    assert "No archive is downloaded." in result.output.replace("\n", " ")


def test_read_only_workspace_can_open_main_menu_and_diagnostics(workspace: Path) -> None:
    # A file where a writable cache would go makes the test independent of user privileges.
    cache = workspace / ".cache"
    cache.write_text("keep")
    initial = set(workspace.iterdir())
    result = runner.invoke(app, [], input="d\nr\n\nq\n")
    assert result.exit_code == 0, result.output[-500:]
    assert "Dependencies" in result.output and "Goodbye." in result.output
    assert initial == set(workspace.iterdir()) and cache.read_text() == "keep"
