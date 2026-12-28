"""Integration tests against the REAL precompiled binaries in ``tools_bin/``.

Opt-in: marked ``integration`` and excluded from the default run (see ``addopts``
in pyproject). Install the tools, then run them explicitly::

    qytrace init && pytest -m integration -q

Why this tier exists
--------------------
Every other test drives *fake* binaries, so none of them can catch the most common
real-world break: an adapter that builds a command the actual tool rejects, or
that expects output the tool does not print. These tests run each genuine binary
through :func:`qytrace.api.run_tool` — the resolution, command, parsing and record
model a user gets — against a small web site on this machine, and check the
records. Nothing leaves the machine, except the lookups of subfinder, urlfinder,
dnsx and dnstwist and, in CI, the download of nuclei's templates.

A tool that is not installed skips its test; with ``QYTRACE_REQUIRE_TOOLS=1`` (the
``tools`` CI workflow) it fails instead, so the tier cannot turn green by skipping.
"""

from __future__ import annotations

import os
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import yaml

from qytrace import api
from qytrace.config import Settings
from qytrace.exceptions import QYTraceError
from qytrace.tools.gowitness import _find_chrome

pytestmark = pytest.mark.integration

_REPO_ROOT = Path(__file__).resolve().parents[2]
_REQUIRED = os.environ.get("QYTRACE_REQUIRE_TOOLS") == "1"

_PAGES = {
    "/": ("text/html", "<html><head><title>Lab Home</title></head><body>hello <a href='/about'>about</a></body></html>"),
    "/about": ("text/html", "<html><head><title>About</title></head><body><script src='/app.js'></script></body></html>"),
    "/app.js": ("application/javascript", "fetch('/api/v2/items')"),
    "/api/v2/items": ("application/json", "[]"),
    "/robots.txt": ("text/plain", "User-agent: *\n"),
}


class _Site(BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        kind, body = _PAGES.get(self.path, ("text/plain", "not found"))
        self.send_response(200 if self.path in _PAGES else 404)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    do_HEAD = do_GET

    def log_message(self, format: str, *args: object) -> None:
        pass


class _Server(ThreadingHTTPServer):
    # ffuf opens 40 connections at once; with Python's queue of 5 macOS refuses most of them.
    request_queue_size = 128


@pytest.fixture(scope="module")
def port() -> Iterator[int]:
    """The port of a web site on 127.0.0.1 — one of the 100 naabu scans by default."""
    for number in (8080, 8000, 8888, 8443, 8081, 5000):
        try:
            server = _Server(("127.0.0.1", number), _Site)
            break
        except OSError:
            continue
    else:
        pytest.skip("no usual web port is free on this machine")
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield number
    server.shutdown()
    server.server_close()


@pytest.fixture
def settings(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Settings:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    return Settings(
        root_dir=_REPO_ROOT, tools_dir=_REPO_ROOT / "tools_bin", reports_dir=tmp_path / "reports", stage_timeout=120
    )


def _missing(reason: str) -> None:
    if _REQUIRED:
        pytest.fail(reason)
    pytest.skip(reason)


def _run(tool: str, settings: Settings, **kwargs: object) -> api.RunOutcome:
    try:
        outcome = api.run_tool(tool, settings=settings, **kwargs)  # type: ignore[arg-type]
    except QYTraceError as exc:
        _missing(f"{exc} (run `qytrace init {tool}`)")
        raise  # unreachable: _missing never returns
    (node,) = outcome.result.nodes
    assert node.ok, f"{tool} failed: {node.error}"
    return outcome


def test_httpx_reads_the_page(settings: Settings, port: int) -> None:
    (page,) = _run("httpx", settings, target=f"http://127.0.0.1:{port}").result.records
    assert (page.kind, page.status_code, page.title) == ("http", 200, "Lab Home")  # type: ignore[attr-defined]


def test_ffuf_finds_a_file_with_the_bundled_wordlist(settings: Settings, port: int) -> None:
    records = _run("ffuf", settings, target=f"http://127.0.0.1:{port}").result.records
    assert f"http://127.0.0.1:{port}/robots.txt" in {r.target for r in records}


@pytest.mark.parametrize("tool", ["naabu", "rustscan"])
def test_a_port_scanner_finds_the_open_port(tool: str, settings: Settings, port: int) -> None:
    records = _run(tool, settings, target="127.0.0.1").result.records
    assert f"127.0.0.1:{port}" in {r.target for r in records if r.kind == "port"} | {
        f"{r.target}:{number}" for r in records for number in getattr(r, "ports_list", "").split(",")
    }


def test_nmap_names_the_service_on_the_scanned_address(settings: Settings, port: int) -> None:
    (service,) = _run("nmap", settings, target=f"127.0.0.1:{port}").result.records
    assert (service.kind, service.target) == ("service", f"127.0.0.1:{port}")


@pytest.fixture
def fresh_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A home directory where nuclei has never run."""
    home = tmp_path / "home"
    for name in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA"):
        monkeypatch.setenv(name, str(home))
    for name in ("XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME"):
        monkeypatch.delenv(name, raising=False)
    home.mkdir()
    return home


def _with_recipe(settings: Settings, root: Path, tool: str, **changes: object) -> Settings:
    """``settings`` for a checkout in ``root`` whose registry has another recipe for ``tool``."""
    registry = yaml.safe_load((_REPO_ROOT / "registry.yaml").read_text(encoding="utf-8"))
    registry[tool].update(changes)
    (root / "registry.yaml").write_text(yaml.safe_dump(registry), encoding="utf-8")
    return settings.model_copy(update={"root_dir": root})


def test_nuclei_reports_a_match(settings: Settings, port: int, tmp_path: Path, fresh_home: Path) -> None:
    """With one template of our own, given through the recipe's static flags."""
    template = tmp_path / "lab-title.yaml"
    template.write_text(
        "id: lab-title\ninfo: {name: Lab page, author: qa, severity: medium, tags: lab}\n"
        "http:\n  - method: GET\n    path: ['{{BaseURL}}']\n"
        "    matchers: [{type: word, words: ['Lab Home']}]\n",
        encoding="utf-8",
    )
    flags = {"-disable-update-check": "", "-templates": str(template)}
    records = _run(
        "nuclei", _with_recipe(settings, tmp_path, "nuclei", interactive_input=flags),
        target=f"http://127.0.0.1:{port}", severity="medium", tags="lab",
    ).result.records
    assert [(r.kind, r.severity, r.name) for r in records] == [("vuln", "medium", "Lab page")]  # type: ignore[attr-defined]


@pytest.mark.skipif(not _REQUIRED, reason="downloads the public template library")
def test_the_first_nuclei_run_fetches_its_templates(
    settings: Settings, port: int, tmp_path: Path, fresh_home: Path
) -> None:
    """With the job's token: hosted runners share addresses, and GitHub limits anonymous requests by address."""
    recipe = _with_recipe(settings, tmp_path, "nuclei", env=["GITHUB_TOKEN"])
    _run(
        "nuclei", recipe.model_copy(update={"stage_timeout": 400}),
        target=f"http://127.0.0.1:{port}", severity="critical", tags="springboot",
    )


def test_gitleaks_finds_a_planted_secret_and_hides_it(settings: Settings, tmp_path: Path) -> None:
    secret = "glpat-" + "1a2B3c4D5e6F7g8H9i0J"
    source = tmp_path / "source"
    source.mkdir()
    (source / "leak.txt").write_text(f'gitlab_token = "{secret}"\n', encoding="utf-8")
    records = _run("gitleaks", settings, target=str(source)).result.records
    assert [r.kind for r in records] == ["secret"]
    assert secret not in records[0].model_dump_json()


def test_gowitness_saves_a_screenshot_the_report_shows(settings: Settings, port: int) -> None:
    if _find_chrome(settings.tools_dir) is None:
        _missing("gowitness needs a headless Chrome/Chromium, none found")
    outcome = _run("gowitness", settings, target=f"http://127.0.0.1:{port}", save=True)
    (shot,) = outcome.result.records
    assert (shot.kind, shot.status_code, shot.title) == ("screenshot", 200, "Lab Home")  # type: ignore[attr-defined]
    name = shot.filename  # type: ignore[attr-defined]
    assert (outcome.session_dir / "screenshots" / name).is_file()
    assert name in outcome.reports["html"].read_text(encoding="utf-8")


def test_subfinder_accepts_the_command(settings: Settings) -> None:
    _run("subfinder", settings, target="example.com")


def test_urlfinder_accepts_the_command(settings: Settings) -> None:
    # What the web archives answer, and whether they do, is not ours to test.
    records = _run("urlfinder", settings, target="example.com").result.records
    assert all("example.com" in record.target for record in records)


def test_katana_follows_links_and_scripts(settings: Settings, port: int) -> None:
    records = _run("katana", settings, target=f"http://127.0.0.1:{port}").result.records
    found = {record.target.removeprefix(f"http://127.0.0.1:{port}") for record in records}
    assert {"/about", "/app.js", "/api/v2/items"} <= found


def test_alterx_guesses_names_beside_the_known_one(settings: Settings) -> None:
    records = _run("alterx", settings, target="api.example.com").result.records
    assert len(records) > 50 and all(record.target.endswith(".example.com") for record in records)


def test_dnsx_keeps_the_name_that_exists(settings: Settings) -> None:
    names = ["github.com", "no-such-name-4f1c.github.com"]
    records = _run("dnsx", settings, inputs=names).result.records
    assert [(record.kind, record.target) for record in records] == [("host", "github.com")]


def test_trufflehog_finds_a_planted_secret_and_hides_it(settings: Settings, tmp_path: Path) -> None:
    password = "Tr0ub4dor" + "Horse9"
    source = tmp_path / "source"
    source.mkdir()
    (source / "deploy.sh").write_text(f"curl https://admin:{password}@intranet.example.com/api\n", encoding="utf-8")
    records = _run("trufflehog", settings, target=str(source)).result.records
    assert [record.kind for record in records] == ["secret"]
    assert password not in records[0].model_dump_json()


@pytest.mark.skipif(not _REQUIRED, reason="looks up several thousand names, which takes about a minute")
def test_dnstwist_finds_registered_look_alikes(settings: Settings) -> None:
    records = _run("dnstwist", settings, target="github.com").result.records
    assert records and "github.com" not in {record.target for record in records}
