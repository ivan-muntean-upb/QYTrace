"""``start.sh``: when it prepares the environment, and that it runs this checkout's code."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.skipif(os.name == "nt", reason="the POSIX launcher")

_ROOT = Path(__file__).resolve().parents[2]

#: Stands in for uv: logs the call and writes an environment tied to its directory.
_UV = """#!/bin/sh
echo "$@" >> "$HOME/uv.log"
[ -e "$HOME/offline" ] && exit 1
mkdir -p .venv/bin
printf '#!/bin/sh\\nexit 0\\n' > .venv/bin/python
printf '#!/bin/sh\\n# %s/.venv/bin/python\\necho "from %s: $*"\\n' "$(pwd -P)" "$(pwd -P)" > .venv/bin/qytrace
chmod +x .venv/bin/python .venv/bin/qytrace
"""


class _Checkout:
    def __init__(self, tmp_path: Path) -> None:
        self.home = tmp_path / "home"
        uv = self.home / ".local" / "bin" / "uv"
        uv.parent.mkdir(parents=True)
        uv.write_text(_UV, encoding="utf-8")
        uv.chmod(0o755)
        self.dir = tmp_path / "my checkout"
        self.dir.mkdir()
        for name in ("start.sh", "qytrace", "uv.lock", "pyproject.toml"):
            shutil.copy(_ROOT / name, self.dir / name)
            os.utime(self.dir / name, (1, 1))

    def start(self, directory: Path) -> subprocess.CompletedProcess[str]:
        env = {"HOME": str(self.home), "PATH": "/usr/bin:/bin"}
        return subprocess.run(
            [str(directory / "qytrace"), "status"], env=env, cwd="/", capture_output=True, text=True, check=False
        )

    @property
    def syncs(self) -> int:
        log = self.home / "uv.log"
        return len(log.read_text(encoding="utf-8").splitlines()) if log.exists() else 0


@pytest.fixture
def checkout(tmp_path: Path) -> _Checkout:
    return _Checkout(tmp_path)


def test_the_first_start_syncs_and_the_next_one_does_not(checkout: _Checkout) -> None:
    for _ in range(2):
        result = checkout.start(checkout.dir)
        assert result.returncode == 0, result.stderr
        assert result.stdout == f"from {checkout.dir.resolve()}: status\n"
    assert checkout.syncs == 1


@pytest.mark.parametrize("original_stays", [True, False], ids=["copied", "moved"])
def test_another_directory_never_runs_the_code_of_the_first(checkout: _Checkout, original_stays: bool) -> None:
    checkout.start(checkout.dir)
    other = checkout.dir.with_name("other")
    if original_stays:
        shutil.copytree(checkout.dir, other)
    else:
        checkout.dir.rename(other)

    assert checkout.start(other).stdout == f"from {other.resolve()}: status\n"


def test_new_dependencies_are_synced_and_offline_starts_with_the_old(checkout: _Checkout) -> None:
    checkout.start(checkout.dir)
    os.utime(checkout.dir / "uv.lock", (4_000_000_000, 4_000_000_000))  # as after `git pull`
    checkout.start(checkout.dir)
    assert checkout.syncs == 2

    (checkout.home / "offline").touch()
    result = checkout.start(checkout.dir)
    assert result.returncode == 0 and "installed ones" in result.stderr


def test_no_environment_and_no_network_is_an_error(checkout: _Checkout) -> None:
    (checkout.home / "offline").touch()
    assert checkout.start(checkout.dir).returncode != 0
