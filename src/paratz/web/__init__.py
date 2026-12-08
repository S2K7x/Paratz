"""Local, read-only web UI (``paratz serve``).

A viewer of the scan output directories, built with the standard library only.
See ``docs/design/02-ux-ui.md`` and ``docs/design/mockup.html`` for the design.
"""

from .runs import discover_runs
from .server import make_server

__all__ = ["discover_runs", "make_server"]
