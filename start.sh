#!/usr/bin/env bash
set -e
cd -- "$(dirname -- "$0")"
if [[ ! -x .venv/bin/qytrace ]]; then
    export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
    if ! command -v uv >/dev/null 2>&1; then
        sh scripts/install-uv.sh
    fi
    uv sync --frozen --inexact
fi
exec .venv/bin/qytrace "$@"
