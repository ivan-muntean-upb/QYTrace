#!/usr/bin/env bash
set -e
cd -- "$(dirname -- "$0")"
# A virtual environment holds absolute paths: in a copied or moved checkout it still
# runs the code of the old directory, or nothing at all once that one is gone.
belongs_here() {
    [[ -x .venv/bin/qytrace && -x .venv/bin/python ]] &&
        { grep -qF -- "$(pwd -P)/.venv/bin/python" .venv/bin/qytrace ||
            grep -qF -- "$PWD/.venv/bin/python" .venv/bin/qytrace; }
}
# Synced once, and again when an update brings other dependencies.
if ! belongs_here || [[ uv.lock -nt .venv/.qytrace-synced || pyproject.toml -nt .venv/.qytrace-synced ]]; then
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
    if ! command -v uv >/dev/null 2>&1; then
        sh scripts/install-uv.sh
    fi
    if uv sync --frozen --inexact; then
        touch .venv/.qytrace-synced
    elif belongs_here; then
        echo "[!] Could not update the dependencies; starting with the installed ones." >&2
    else
        exit 1
    fi
fi
exec .venv/bin/qytrace "$@"
