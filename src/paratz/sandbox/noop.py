from __future__ import annotations

from .base import CommandResult, Sandbox


class NoopSandbox(Sandbox):
    """Executes nothing. Records requested commands and refuses to run them.

    This is the v0.1 default: Paratz can be wired together and audited without
    any risk of running a real command. The Docker-backed sandbox replaces it
    in a later version.
    """

    name = "noop"

    def __init__(self) -> None:
        self.requested: list[list[str]] = []

    def run(self, command: list[str]) -> CommandResult:
        self.requested.append(command)
        return CommandResult(
            exit_code=0,
            stdout="",
            stderr="noop sandbox: command not executed (v0.1 runs no tools)",
        )
