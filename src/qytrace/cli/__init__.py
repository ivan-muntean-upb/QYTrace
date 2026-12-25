"""Typer CLI — the public face of qytrace.

Three commands, matching the acceptance criteria in the technical specification:

* ``qytrace init [tools...]`` — fetch precompiled binaries into ``tools_bin/``
  (zero-friction: only Python, Git and curl/wget are required of the user).
* ``qytrace run <tool> -t <target> (-l <hosts>)`` — run a single registered tool
  through its adapter and stream validated JSONL records.
* ``qytrace pipeline <name> -t <domain>`` — run a ready-made pipeline
  (e.g. ``recon-to-vuln``) and render HTML + JSON reports.

A crashed/failed child never aborts the CLI: :class:`PipelineEngine` converts
stage failures into a ``NodeResult`` and the command exits with a helpful status.
"""

from __future__ import annotations

import importlib

from qytrace.cli.app import app

# Importing the command modules registers their commands on `app` in this
# order — the order `qytrace --help` lists them. The launcher comes last: it
# adds the callback that opens the menu when no command is given.
for _module in ('tools', 'plugins', 'reports', 'triage', 'scan', 'schedule', 'review', 'dependencies', 'launcher'):
    importlib.import_module(f"qytrace.cli.{_module}")

__all__ = ["app"]
