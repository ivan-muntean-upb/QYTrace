#!/bin/bash
# Finder launches .command files in Terminal with the home directory as cwd.
set -e
cd -- "$(dirname -- "$0")"
exec ./qytrace "$@"
