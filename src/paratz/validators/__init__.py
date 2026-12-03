"""Deterministic validators.

A validator turns a *suspicion* into *proof*. It does not trust an error
message or a model's opinion: it runs a reproducible experiment whose outcome a
non-vulnerable target cannot fake. Only a validator can move a finding to the
EXPLOITED state, which is the only state Paratz ever reports (Shannon's "no
exploit, no report"; XBOW's per-class deterministic validation).
"""

from .base import ValidationResult, Validator
from .sqli import SqliValidator

__all__ = ["SqliValidator", "ValidationResult", "Validator"]
