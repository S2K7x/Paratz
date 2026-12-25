from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import Any

from ..findings import Evidence
from ..http import HttpClient


@dataclass
class ValidationResult:
    """The outcome of one validation experiment.

    ``confirmed`` is only True when the experiment demonstrated the
    vulnerability in a way a non-vulnerable target could not reproduce. The
    evidence is the request/response trail that proves it, suitable for a human
    (or a re-test) to replay.
    """

    confirmed: bool
    technique: str = ""
    detail: str = ""
    evidence: list[Evidence] = field(default_factory=list)
    # Set when the experiment could not decide either way (as opposed to the
    # target refusing the attack): why. Never a finding.
    inconclusive: str = ""
    # What a later run needs to repeat exactly this experiment (see proofs.py).
    replay: dict[str, Any] = field(default_factory=dict)


class Validator(abc.ABC):
    """Runs a reproducible experiment to prove (or refute) one vulnerability."""

    vuln_class: str = "abstract"
    cwe: str | None = None

    @abc.abstractmethod
    def validate(
        self,
        http: HttpClient,
        url: str,
        param: str,
        baseline_value: str,
    ) -> ValidationResult:
        raise NotImplementedError
