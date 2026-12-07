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
deterministic, and non-destructive by construction.

## IDOR (`knowledge/idor.py`)

Distilled from:

- **OWASP WSTG** — Testing for Insecure Direct Object References
  (WSTG-ATHZ-04), and **OWASP API Security Top 10** — API1:2023 Broken Object
  Level Authorization (BOLA): the cross-account differential methodology.
- **PortSwigger Web Security Academy** — Access control / IDOR: reference
  manipulation and horizontal vs vertical access control.
- **HackTricks** — IDOR: object-reference parameter naming and value shapes.
- **PayloadsAllTheThings** — Insecure Direct Object References.

Here the model only **names candidate object-reference parameters** (e.g. `id`,
`user_id`, `doc`). It never invents an identifier or picks a victim: Paratz
probes with the **real object ids the authorized accounts own** (from the rules
of engagement), sends only read-only GETs, and the deterministic cross-account
oracle proves any finding. The model widens *where to look*; it cannot forge a
read, create a finding, or exclude a real candidate.

## XSS (`knowledge/xss.py`)

Distilled from:

- **OWASP WSTG** — Testing for Reflected/Stored Cross Site Scripting
  (WSTG-INPV-01/02).
- **PortSwigger Web Security Academy** — Cross-site scripting: the injection
  *contexts* (HTML text, attribute, JS string, URL) and the cheat sheet.
- **HackTricks** — XSS.
- **PayloadsAllTheThings** — XSS Injection.

XSS is proven by **execution in a real headless browser, not reflection**. The
model only names which *contexts* to try (e.g. `html-text`, `img-onerror`,
`attr-break-dq`); Paratz maps each to a fixed payload template that calls only a
unique marker (`window.__paratz_mark('<nonce>')`) and nothing else. So the model
can prioritize real contexts, but no model output becomes script, nothing
destructive runs, and the browser’s execution of the marker — reproduced with a
fresh nonce — is the proof.

See
[docs/architecture.md](architecture.md) (“Model routing”) and
[docs/adr/0007-model-routing.md](adr/0007-model-routing.md).
