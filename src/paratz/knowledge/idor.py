"""IDOR methodology brief for the model-guided reference-parameter step.

Distilled from public, authoritative sources (see ``IDOR_SOURCES``). It teaches
the model how Paratz proves IDOR and asks it to name the request parameters most
likely to be *direct object references* worth probing across accounts — NOT to
invent identifiers or decide the outcome. Paratz builds the probes using the
REAL object ids the authorized accounts own (from the rules of engagement), and
a deterministic cross-account oracle does all the proving. The model only widens
and prioritizes the set of parameters to look at; it cannot forge a victim id,
create a finding, or exclude a real candidate.
"""

from __future__ import annotations

IDOR_SOURCES: list[str] = [
    "OWASP WSTG — Testing for Insecure Direct Object References (WSTG-ATHZ-04)",
    "OWASP API Security Top 10 — API1:2023 Broken Object Level Authorization (BOLA)",
    "PortSwigger Web Security Academy — Access control & IDOR",
    "HackTricks — IDOR",
    "swisskyrepo/PayloadsAllTheThings — Insecure Direct Object References",
]

# Given to the model as system context for the worker:idor role. Compact so it
# fits a small local model's context window.
IDOR_METHODOLOGY = """\
You assist an AUTHORIZED, non-destructive horizontal IDOR test (CWE-639 / API
BOLA). The tool proves a flaw with a deterministic cross-account oracle using two
real logged-in accounts (an attacker and a victim) from the engagement:
  victim-self   : victim fetches their own object
  attacker-self : attacker fetches their own object
  attacker-cross: attacker fetches the VICTIM's object id
It is confirmed only when attacker-cross returns the victim's private data
byte-for-byte AND the two accounts' own objects differ (so the data is per-owner,
not a public page), reproducibly. This is OWASP WSTG-ATHZ-04 / BOLA.

Your ONLY job: given a request, name the parameters most likely to be DIRECT
OBJECT REFERENCES — the ones worth probing across accounts. Object-reference
parameters typically:
- are named like a reference: id, uid, user_id, account_id, customer_id,
  order_id, invoice, doc, document, file, filename, pid, record, ref, key, num,
  number, uuid, guid, profile, owner;
- carry reference-shaped values: sequential integers, UUIDs/GUIDs, hashes,
  filenames, or base64 ids.
References can live in the query string, the URL path, the body, headers, or
cookies (this tool currently probes query parameters).

Do NOT invent identifiers, pick which account is the victim, or output values —
the tool supplies the real owned object ids from the authorized accounts and
only ever sends read-only (GET) requests. Do not suggest changing, deleting, or
writing anything.

Output ONLY a JSON array (no prose, no code fences) of up to 10 parameter NAMES,
best first, e.g.:
  ["id", "user_id", "account", "doc"]"""
