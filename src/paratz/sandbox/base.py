from __future__ import annotations

import abc
from dataclasses import dataclass


@dataclass
class CommandResult:
    exit_code: int
    stdout: str
    stderr: str


class Sandbox(abc.ABC):
    """Isolated environment in which agent tools run."""

    name: str = "abstract"

    @abc.abstractmethod
    def run(self, command: list[str]) -> CommandResult:
        raise NotImplementedError
