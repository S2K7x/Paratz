# Methodology sources

Paratz grounds its model-guided steps in public, authoritative penetration-
testing methodology, so a local open-weight model proposes *in-method* ideas
instead of guessing. These briefs live in `src/paratz/knowledge/` and are given
to the model as context for the relevant worker role. They are **context, not
authority**: the model only ever proposes candidate techniques, and a
deterministic validator proves every finding regardless of what the model says.

The payloads themselves are **built by Paratz**, not emitted by the model — for
SQL injection the model only selects a context *shape* (how the value breaks out
of its SQL literal, and how to terminate the statement) from a fixed whitelist,
and Paratz constructs the always-non-destructive boolean differential
(`AND 1=1` vs `AND 1=2`). No model output can introduce destructive SQL.

## SQL injection (`knowledge/sqli.py`)

Distilled from:

- **OWASP Web Security Testing Guide** — Testing for SQL Injection
  (WSTG-INPV-05): the structured black-box methodology (detection → boolean →
  error → UNION → blind/time → OOB).
- **PortSwigger Web Security Academy** — SQL injection, Blind SQL injection, and
  the SQL injection cheat sheet: the boolean conditional-response oracle and the
  per-database breakout/comment syntax.
- **HackTricks** — SQL Injection: practical context-detection and WAF-bypass
  shapes.
- **PayloadsAllTheThings** (`swisskyrepo/PayloadsAllTheThings`, SQL Injection) —
  verbatim logic-test and boolean-blind payload forms and comment terminators
  (MIT-licensed reference material; used as methodology, no code copied).

Only the *technique* is reused — the booleans Paratz sends are its own,
deterministic, and non-destructive by construction. See
[docs/architecture.md](architecture.md) (“Model routing”) and
[docs/adr/0007-model-routing.md](adr/0007-model-routing.md).
