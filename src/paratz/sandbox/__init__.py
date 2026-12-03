"""Sandbox abstraction.

Agents run their tools inside an isolated sandbox. A later version provides a
Docker-backed sandbox (ephemeral container, target repo mounted read-only, no
host Docker socket) following Shannon/PentAGI/Aikido. v0.1 ships only a safe
no-op sandbox so nothing is executed during development and tests.
"""

from .base import CommandResult, Sandbox
from .noop import NoopSandbox

__all__ = ["CommandResult", "NoopSandbox", "Sandbox"]
