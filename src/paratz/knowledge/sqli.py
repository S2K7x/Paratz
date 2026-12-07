"""SQL-injection methodology brief for the model-guided payload step.

Distilled from public, authoritative sources (see ``SQLI_SOURCES``). It teaches
the model *how Paratz tests* and asks it to pick, for one injection point, the
context shapes most worth trying — NOT to write raw SQL. Paratz builds the
actual probe payloads from the model's chosen shapes, and they are always the
non-destructive boolean differential (``AND 1=1`` vs ``AND 1=2``). This keeps the
model useful (it prioritizes contexts, informed by real methodology) while the
payloads stay safe by construction and a deterministic oracle does the proving.
"""

from __future__ import annotations

SQLI_SOURCES: list[str] = [
    "OWASP WSTG — Testing for SQL Injection (WSTG-INPV-05)",
    "PortSwigger Web Security Academy — SQL injection (incl. blind + cheat sheet)",
    "HackTricks — SQL Injection",
    "swisskyrepo/PayloadsAllTheThings — SQL Injection",
]

# Given to the model as system context for the worker:sqli role. Kept compact so
# it fits a small local model's context window.
SQLI_METHODOLOGY = """\
You assist an AUTHORIZED, non-destructive SQL-injection test. The tool proves a
flaw with a deterministic boolean-differential oracle: for one request parameter
it compares three responses —
  baseline    : param = V
  always-true : the injected query still returns the baseline rows
  always-false: the injected query returns nothing (response changes)
If, and only if, the always-true response matches the baseline and the
always-false response differs (reproducibly), the parameter is injectable. This
mirrors boolean-based blind SQLi (OWASP WSTG-INPV-05, PortSwigger, HackTricks).

Your ONLY job: given one injection point, choose which injection CONTEXT SHAPES
to try, best first. A shape is a (boundary, terminator) pair:

- boundary: how the value breaks out of its surrounding SQL literal. One of:
    ""   numeric context, no quotes      (e.g. id=1)
    '    single-quoted string            (e.g. name='...')
    "    double-quoted string
    )    value inside parentheses        (e.g. IN (1), func(1))
    ')   single-quoted inside parens
    ")   double-quoted inside parens
- terminator: how to neutralize the rest of the statement after injecting. One of:
    ""      none — re-balance the quote instead (only for "", "'" or '"')
    "-- -"  SQL line comment (portable; trailing text ignored)
    "--"    SQL line comment
    "#"     MySQL line comment
    "/*"    block-comment start

Guidance (from the methodology):
- Try the numeric shape first on parameters that look numeric; try single-quote
  first on text parameters. These two cover most cases.
- Then widen: double-quote, parenthesis-wrapped (common in IN(...) / function
  calls), and comment-terminated variants of each.
- A comment terminator is the robust way to break out of quotes/parentheses; the
  re-balanced (no-terminator) form is cleanest for simple numeric/quoted cases.
- Prefer a handful of high-value shapes over a long list; the oracle tests each.

Do NOT output raw SQL, UNION/ORDER BY/stacked queries, time delays, or data-
changing statements — the tool builds only the harmless 1=1 / 1=2 probes itself.

Output ONLY a JSON array (no prose, no code fences) of up to 8 objects:
  [{"name": "single-quote comment", "boundary": "'", "terminator": "-- -"}, ...]
Use only the boundary and terminator values listed above."""
