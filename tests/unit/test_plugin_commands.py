"""Enabling and disabling plugin packages: ``plugins.yaml``, the states right after, and the commands."""

from __future__ import annotations

import io
import json
from pathlib import Path

import pytest
import yaml
from rich.console import Console
from typer.testing import Result

from qytrace.cli import app, launcher, views
from qytrace.config import Settings, load_settings
from qytrace.core import plugins as enabling
from qytrace.core.workspace import open_manager
from qytrace.exceptions import PluginError
from qytrace.logging import THEME
from qytrace.manager import plugins

from . import test_cli as base
from ._dists import install
from .test_plugin_tools import BAR, PROBE, SAMPLE

#: A manifest the loader refuses: no install recipe.
BROKEN = "contract: 1\ntarget: ['-u', '{target}']\nrecord: {kind: http, target: url}\n"


@pytest.fixture(autouse=True)
def workspace(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, site: Path) -> Path:
    """The CLI tests' workspace of fake tools and two plugin packages installed, none
    enabled: ``qytrace-sample`` (a manifest) and ``qytrace-bar`` (code)."""
    base._write_fake_binaries(tmp_path / "tools_bin")
    base._write_registry(tmp_path)
    base.TestBaselineComparison._tool_prints(tmp_path, "sample", {"url": "https://sample.example.com/", "status_code": 200})
    install(site, "qytrace-sample", manifests={"sample": "qytrace_sample"}, files={"qytrace_sample/sample.yaml": SAMPLE})
    install(site, "qytrace-bar", tools={"bar": "qytrace_bar:PLUGIN"}, files={"qytrace_bar/__init__.py": BAR})
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(plugins, "_LOADED", {})
    monkeypatch.setattr(plugins, "_WARNED", set())
    return tmp_path


def _file(workspace: Path) -> plugins.PluginsFile:
    return plugins.read_plugins_file(workspace / "plugins.yaml")


# -- enabling and disabling ----------------------------------------------------------------
def test_enabling_a_manifest_package_writes_plugins_yaml_and_loads_it_at_once(workspace: Path) -> None:
    result = enabling.enable_plugin(load_settings(), "qytrace-sample")

    assert (result.package, result.already, result.working) == ("qytrace-sample", False, True)
    assert [(info.tool, info.state) for info in result.tools] == [("sample", "enabled")]
    assert _file(workspace) == plugins.PluginsFile(enabled=frozenset({"qytrace-sample"}))


def test_a_package_is_found_however_its_name_is_spelled(workspace: Path) -> None:
    assert enabling.enable_plugin(load_settings(), "QYTrace_Sample").package == "qytrace-sample"
    assert _file(workspace).enabled == {"qytrace-sample"}


def test_enabling_it_again_changes_nothing(workspace: Path) -> None:
    enabling.enable_plugin(load_settings(), "qytrace-sample")
    before = (workspace / "plugins.yaml").read_bytes()

    again = enabling.enable_plugin(load_settings(), "qytrace-sample")

    assert again.already and again.working
    assert (workspace / "plugins.yaml").read_bytes() == before


def test_a_code_package_is_enabled_only_when_its_code_is_allowed(workspace: Path) -> None:
    with pytest.raises(enabling.CodeNotAllowed, match="Python that would run inside qytrace.*--allow-code"):
        enabling.enable_plugin(load_settings(), "qytrace-bar")
    assert not (workspace / "plugins.yaml").exists()

    result = enabling.enable_plugin(load_settings(), "qytrace-bar", allow_code=True)

    assert [(info.tool, info.state) for info in result.tools] == [("bar", "enabled")]
    assert _file(workspace) == plugins.PluginsFile(
        enabled=frozenset({"qytrace-bar"}), allow_code=frozenset({"qytrace-bar"})
    )


def test_allowing_code_for_a_manifest_package_allows_none(workspace: Path) -> None:
    # Were it written to allow_code, a release that starts shipping Python would load it.
    enabling.enable_plugin(load_settings(), "qytrace-sample", allow_code=True)

    assert _file(workspace).allow_code == frozenset()


def test_an_unknown_package_names_those_that_declare_tools(workspace: Path) -> None:
    with pytest.raises(enabling.UnknownPackage, match=r"'qytrace-nope'.*those that do: qytrace-bar, qytrace-sample"):
        enabling.enable_plugin(load_settings(), "qytrace-nope")
    assert not (workspace / "plugins.yaml").exists()


def test_a_broken_package_stays_enabled_so_a_fixed_release_needs_nothing_more(workspace: Path, site: Path) -> None:
    install(site, "qytrace-broken", manifests={"broken": "qytrace_broken"}, files={"qytrace_broken/broken.yaml": BROKEN})

    result = enabling.enable_plugin(load_settings(), "qytrace-broken")

    assert not result.working and [info.state for info in result.tools] == ["broken"]
    assert _file(workspace).enabled == {"qytrace-broken"}


def test_disabling_takes_a_package_off_both_lists_and_says_whether_it_was_there(workspace: Path) -> None:
    enabling.enable_plugin(load_settings(), "qytrace-bar", allow_code=True)

    assert enabling.disable_plugin(load_settings(), "qytrace-bar") is True
    assert _file(workspace) == plugins.PluginsFile()
    assert enabling.disable_plugin(load_settings(), "qytrace-bar") is False


def test_disabling_a_package_that_is_gone_removes_it_from_the_file(workspace: Path) -> None:
    (workspace / "plugins.yaml").write_text("enabled: [qytrace-gone, qytrace-sample]\n", encoding="utf-8")

    assert enabling.disable_plugin(load_settings(), "qytrace-gone") is True
    assert _file(workspace).enabled == {"qytrace-sample"}


def test_a_plugins_yaml_that_cannot_be_read_is_left_as_it_is(workspace: Path) -> None:
    (workspace / "plugins.yaml").write_text("enabled: [unclosed\n", encoding="utf-8")

    with pytest.raises(PluginError, match="not valid YAML"):
        enabling.enable_plugin(load_settings(), "qytrace-sample")
    with pytest.raises(PluginError, match="not valid YAML"):
        enabling.disable_plugin(load_settings(), "qytrace-sample")
    assert (workspace / "plugins.yaml").read_text(encoding="utf-8") == "enabled: [unclosed\n"


def test_plugins_yaml_is_written_whole_and_reads_back(tmp_path: Path) -> None:
    where = tmp_path / "elsewhere"
    where.mkdir()
    path = where / "plugins.yaml"
    chosen = plugins.PluginsFile(enabled=frozenset({"qytrace-foo", "123"}), allow_code=frozenset({"123"}))

    plugins.write_plugins_file(path, chosen)

    assert path.read_text(encoding="utf-8").startswith("# managed by `qytrace plugins enable/disable`\n")
    assert yaml.safe_load(path.read_text(encoding="utf-8")) == {"enabled": ["123", "qytrace-foo"], "allow_code": ["123"]}
    assert plugins.read_plugins_file(path) == chosen
    assert [p.name for p in where.iterdir()] == ["plugins.yaml"]  # no temp file left behind


def test_a_plugins_yaml_that_cannot_be_written_is_a_plugin_error(tmp_path: Path) -> None:
    (tmp_path / "a-file").write_text("", encoding="utf-8")

    with pytest.raises(PluginError, match="cannot be written"):
        plugins.write_plugins_file(tmp_path / "a-file" / "plugins.yaml", plugins.PluginsFile())


# -- the plugins command ---------------------------------------------------------------------
#: A manifest tool whose recipe asks for a variable of its own.
KEYED = (
    "contract: 1\n"
    "install: {repo: acme/keyed, asset_patterns: [], binary: keyed, env: [KEYED_TOKEN]}\n"
    "target: ['-u', '{target}']\n"
    "list: ['-l', '{input_file}']\n"
    "record: {kind: http, target: url}\n"
)


def _plugins(*args: str) -> Result:
    return base.runner.invoke(app, ["plugins", *args])


def _text(result: Result) -> str:
    """The output with Rich's line folding and padding undone."""
    return " ".join(result.stdout.split())


def _squashed(result: Result) -> str:
    """The output without any whitespace: a table cell folds mid-word on a narrow console."""
    return "".join(result.stdout.split())


def test_plugins_lists_each_tool_with_its_package_kind_env_state_and_reason(site: Path) -> None:
    install(site, "qytrace-keyed", manifests={"keyed": "qytrace_keyed"}, files={"qytrace_keyed/keyed.yaml": KEYED})

    result = _plugins()

    assert result.exit_code == 0, result.stdout
    rows = {line.split()[0]: line.split() for line in result.stdout.splitlines() if line.startswith("qytrace-")}
    assert rows["qytrace-sample"][:5] == ["qytrace-sample", "1.0", "manifest", "sample", "disabled"]
    assert rows["qytrace-bar"][:5] == ["qytrace-bar", "1.0", "code", "bar", "disabled"]
    assert rows["qytrace-keyed"][:5] == ["qytrace-keyed", "1.0", "manifest", "keyed", "disabled"]
    # Under the table, a line per tool: its env: (a disabled manifest's is read from
    # its YAML — reading runs nothing) and why it is not in use.
    assert "keyed: env KEYED_TOKEN — enable it with `qytrace plugins enable qytrace-keyed`" in _text(result)
    assert "sample: enable it with `qytrace plugins enable qytrace-sample`" in _text(result)
    # The hint works as it is: without its flag a code package is refused.
    assert "bar: enable it with `qytrace plugins enable qytrace-bar --allow-code`" in _text(result)


def test_with_no_plugin_installed_plugins_says_how_to_add_one(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugins, "discover", lambda: [])

    result = _plugins()

    assert result.exit_code == 0
    assert "`uv tool install qytrace --with qytrace-foo`, or `pip install qytrace-foo`" in _text(result)


def test_enable_loads_the_package_and_shows_its_tools(workspace: Path) -> None:
    result = _plugins("enable", "qytrace-sample")

    assert result.exit_code == 0, result.stdout
    assert _text(result).startswith("Enabled qytrace-sample. kind tool state manifest sample enabled")
    assert _file(workspace).enabled == {"qytrace-sample"}


def test_enabling_again_says_already_enabled_and_exits_0() -> None:
    _plugins("enable", "qytrace-sample")

    result = _plugins("enable", "qytrace-sample")

    assert result.exit_code == 0
    assert _text(result).startswith("qytrace-sample: already enabled")


def test_a_code_package_without_allow_code_exits_2_and_says_what_it_would_reach(workspace: Path) -> None:
    refused = _plugins("enable", "qytrace-bar")
    allowed = _plugins("enable", "qytrace-bar", "--allow-code")

    assert refused.exit_code == 2
    assert "ships Python that would run inside qytrace, with access to everything qytrace can reach" in _text(refused)
    assert "`qytrace plugins enable qytrace-bar --allow-code`" in _text(refused)
    assert allowed.exit_code == 0, allowed.stdout
    assert _file(workspace).allow_code == {"qytrace-bar"}


def test_an_unknown_package_exits_2_and_names_those_that_declare_tools() -> None:
    result = _plugins("enable", "qytrace-nope")

    assert result.exit_code == 2
    assert "those that do: qytrace-bar, qytrace-sample" in _text(result)


def test_a_broken_package_exits_1_and_stays_enabled(workspace: Path, site: Path) -> None:
    install(site, "qytrace-broken", manifests={"broken": "qytrace_broken"}, files={"qytrace_broken/broken.yaml": BROKEN})

    result = _plugins("enable", "qytrace-broken")

    assert result.exit_code == 1
    assert " broken " in _text(result)
    assert _file(workspace).enabled == {"qytrace-broken"}


def test_disable_says_what_it_did_and_can_be_repeated(workspace: Path) -> None:
    _plugins("enable", "qytrace-sample")

    first, again = _plugins("disable", "qytrace-sample"), _plugins("disable", "qytrace-sample")

    assert (first.exit_code, _text(first)) == (0, "Disabled qytrace-sample.")
    assert (again.exit_code, _text(again)) == (0, "qytrace-sample was not enabled.")
    assert _file(workspace) == plugins.PluginsFile()


def test_a_plugins_yaml_that_cannot_be_read_exits_2(workspace: Path) -> None:
    (workspace / "plugins.yaml").write_text("enabled: [unclosed\n", encoding="utf-8")

    for command in (("enable", "qytrace-sample"), ("disable", "qytrace-sample")):
        result = _plugins(*command)
        assert result.exit_code == 2
        assert "not valid YAML" in _text(result)


def test_help_lists_one_new_command_plugins_with_enable_and_disable_under_it() -> None:
    top = base.runner.invoke(app, ["--help"])
    own = _plugins("--help")

    listed = [line.strip("│| ").split()[0] for line in top.stdout.splitlines() if line.strip("│| ")[:1].isalpha()]
    assert listed.count("plugins") == 1
    assert {"enable", "disable"} <= set(_text(own).split())


# -- where a tool comes from: status and the launcher ----------------------------------------
def _row(result: Result, tool: str) -> str:
    """The inventory row of ``tool`` without the panel's borders, whitespace squeezed."""
    (line,) = [line for line in result.stdout.splitlines() if line.strip("║│| ").split()[:1] == [tool]]
    return " ".join(line.strip("║│| ").split())


def test_status_says_where_each_tool_comes_from_and_counts_the_plugins() -> None:
    _plugins("enable", "qytrace-sample")

    result = base.runner.invoke(app, ["status"])

    assert result.exit_code == 0, result.stdout
    assert _row(result, "sample").endswith("qytrace-sample 1.0")
    assert _row(result, "subfinder").endswith("built-in")
    assert "plugins 1 enabled, 1 disabled" in _text(result)


def test_with_no_plugin_installed_status_says_so(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(plugins, "discover", lambda: [])

    result = base.runner.invoke(app, ["status"])

    assert "plugins none installed" in _text(result)


def test_the_launcher_offers_an_enabled_plugin_tool_and_no_other() -> None:
    def offered() -> list[str]:
        manager = open_manager(load_settings())
        try:
            return [option.name for option in launcher._menu_options(manager.registry.names())]
        finally:
            manager.close()

    before = offered()
    _plugins("enable", "qytrace-sample")
    after = offered()

    assert "sample" not in before and "bar" not in before
    assert "sample" in after and "bar" not in after


# -- where a run's plugin tools came from, in report.json -------------------------------------
def _run_block(workspace: Path, session: str) -> dict[str, object]:
    report = json.loads((workspace / "reports" / session / "report.json").read_text(encoding="utf-8"))
    return dict(report["run"])


def test_a_saved_run_of_a_plugin_tool_records_its_package(workspace: Path) -> None:
    _plugins("enable", "qytrace-sample")

    result = base.runner.invoke(app, ["run", "sample", "-t", "https://sample.example.com/", "--save", "--session", "s1"])

    assert result.exit_code == 0, result.stdout
    assert _run_block(workspace, "s1")["tool_plugins"] == {"sample": "qytrace-sample 1.0"}


def test_a_saved_pipeline_records_the_package_of_each_plugin_tool_it_ran(workspace: Path) -> None:
    (workspace / "pipelines").mkdir()
    (workspace / "pipelines" / "probe.yaml").write_text(PROBE, encoding="utf-8")
    _plugins("enable", "qytrace-sample")

    result = base.runner.invoke(app, ["pipeline", "probe", "-t", "example.com", "--session", "p1", "--no-mail"])

    assert result.exit_code == 0, result.stdout
    assert _run_block(workspace, "p1")["tool_plugins"] == {"sample": "qytrace-sample 1.0"}


def test_a_run_of_built_in_tools_records_no_plugins(workspace: Path) -> None:
    result = base.runner.invoke(app, ["run", "subfinder", "-t", "example.com", "--save", "--session", "s2"])

    assert result.exit_code == 0, result.stdout
    assert "tool_plugins" not in _run_block(workspace, "s2")


# -- final review: narrow terminals, a fresh install, a broken plugins.yaml, re-enabling -----
#: A manifest package with a realistic, long name and a variable of its own.
WAPPALYZER = KEYED.replace("acme/keyed", "acme/wappalyzer").replace("keyed", "wappalyzer").replace(
    "KEYED_TOKEN", "WAPPALYZER_API_KEY"
)


def test_on_80_columns_the_plugin_table_keeps_names_and_states_whole(workspace: Path, site: Path) -> None:
    install(site, "qytrace-wappalyzer", version="2.4.1", manifests={"wappalyzer": "qytrace_wappalyzer"},
            files={"qytrace_wappalyzer/wappalyzer.yaml": WAPPALYZER})
    # qytrace-bar enabled by hand, without its code allowed: the longest state there is.
    (workspace / "plugins.yaml").write_text("enabled: [qytrace-bar]\n", encoding="utf-8")

    result = _plugins()

    assert result.exit_code == 0, result.stdout
    words = _text(result).split()
    assert {"qytrace-wappalyzer", "2.4.1", "code-not-allowed", "disabled"} <= set(words)
    # An env: and a reason are a line of their own: a variable or a command can be copied whole.
    assert "wappalyzer: env WAPPALYZER_API_KEY — enable it with `qytrace plugins enable qytrace-wappalyzer`" in _text(
        result
    )
    assert "`qytrace plugins enable qytrace-bar --allow-code`" in _text(result)


def test_without_plugin_tools_the_tool_inventory_has_no_origin_column() -> None:
    def headers() -> list[str]:
        manager = open_manager(load_settings())
        try:
            rows = views._tool_rows(manager, manager.settings.tools_dir)
        finally:
            manager.close()
        return [str(column.header) for column in views._tools_table(rows, numbered=False, capability=False).columns]

    without = headers()
    _plugins("enable", "qytrace-sample")

    assert "origin" not in without
    assert "origin" in headers()


def test_the_launcher_without_plugins_shows_every_cell_whole_at_100_columns(workspace: Path) -> None:
    manager = open_manager(load_settings())
    try:
        rows = views._tool_rows(manager, manager.settings.tools_dir)
    finally:
        manager.close()
    screen = Console(width=100, record=True, file=io.StringIO(), force_terminal=False, theme=THEME)

    screen.print(launcher._LauncherView(rows, load_settings()))

    assert "…" not in screen.export_text()


def test_status_on_80_columns_keeps_tool_names_and_states_whole_beside_a_long_plugin_name(
    workspace: Path, site: Path
) -> None:
    gospider = SAMPLE.replace("acme/sample", "acme/gospider").replace("binary: sample", "binary: gospider")
    install(site, "qytrace-projectdiscovery-gospider", version="1.12.0", manifests={"gospider": "qytrace_gospider"},
            files={"qytrace_gospider/gospider.yaml": gospider})
    base.TestBaselineComparison._tool_prints(workspace, "gospider", {"url": "https://k.example.com/", "status_code": 200})
    _plugins("enable", "qytrace-projectdiscovery-gospider")

    result = base.runner.invoke(app, ["status"])

    assert result.exit_code == 0, result.stdout
    for tool in ("subfinder", "gospider"):  # _row finds a tool by its whole name
        assert "■ ready" in _row(result, tool), _row(result, tool)


def test_enabling_creates_the_workspace_directory_when_it_is_not_there_yet(tmp_path: Path) -> None:
    # A wheel install's workspace is a per-user directory nothing has made yet.
    fresh = tmp_path / "fresh" / "qytrace"

    result = enabling.enable_plugin(Settings(root_dir=fresh), "qytrace-sample")

    assert result.working
    assert plugins.read_plugins_file(fresh / "plugins.yaml").enabled == {"qytrace-sample"}


def test_plugins_says_when_plugins_yaml_cannot_be_read_and_exits_2(workspace: Path) -> None:
    (workspace / "plugins.yaml").write_text("enabled: [qytrace-sample\n", encoding="utf-8")

    result = _plugins()

    assert result.exit_code == 2
    assert "not valid YAML" in _text(result)


def test_enabling_an_allowed_code_package_again_needs_no_flag() -> None:
    _plugins("enable", "qytrace-bar", "--allow-code")

    again = _plugins("enable", "qytrace-bar")

    assert again.exit_code == 0, again.stdout
    assert _text(again).startswith("qytrace-bar: already enabled")
