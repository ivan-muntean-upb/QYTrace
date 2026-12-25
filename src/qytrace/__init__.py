"""QYTrace terminal application and Python API."""

from __future__ import annotations

import logging

__version__ = "2.0.3"

# A library's records go where its caller's logging sends them: the CLI sets up
# its handlers, a script that sets up none gets nothing — not Python's
# last-resort handler printing warnings to stderr.
logging.getLogger("qytrace").addHandler(logging.NullHandler())

__all__ = ["__version__"]
