"""Curated, cited methodology context given to the model per vulnerability class.

These are short best-practice briefs distilled from public, authoritative
sources (OWASP Web Security Testing Guide, PortSwigger Web Security Academy,
HackTricks, PayloadsAllTheThings). They ground a local open-weight model so it
proposes good, in-method ideas instead of guessing. They are *context*, not
instructions to Paratz: the model only ever proposes, and a deterministic
validator proves every finding regardless of what the model says.
"""

from .sqli import SQLI_METHODOLOGY, SQLI_SOURCES

__all__ = ["SQLI_METHODOLOGY", "SQLI_SOURCES"]
