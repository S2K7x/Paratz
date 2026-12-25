# ADR-0009: Tests that change data (mass assignment)

- Status: Accepted (first used by mass assignment, v0.5)
- Date: 2026-12-25

## Context
Mass assignment (CWE-915) is only visible by writing: send a field the user must
not control, then look whether it was stored. Until now every validator either
reads or replays a form the application offers. The threat model (T2) requires
that changing data is impossible without explicit, logged sign-off.

## Decision
A test may change data only if **all** of these hold, each enforced in code:

1. **Two opt-ins in the rules of engagement**: `allow_destructive: true`, and an
   entry that names the endpoint, the account, the field and the value. Neither
   does anything alone. Nothing is discovered, inferred or suggested by a model.
2. **Only the test account's own object.** The path uses `{id}`, filled from the
   account's `owned_object_ids`. Literal ids, patterns, queries and encodings are
   refused when the file is loaded.
3. **Reversible before it starts.** The original value must be readable and
   stable, otherwise nothing is written.
4. **One field per request, `PATCH` only.** `PUT` replaces the whole object and
   could erase fields that the API does not show; `POST` may create objects that
   cannot be removed.
5. **Always put back**, also after a network failure or Ctrl-C, and checked by
   reading again. The original value is written to the audit log *before* the
   write (`data_write`), so it survives a killed process.
6. **A failed restore is loud**: a section in the report, an error, and no more
   tests of this kind with that account.
7. **Last stage, one run.** A leftover value cannot distort other stages, and
   consensus does not repeat a write.

Scope, the impact level and plan approval apply as everywhere else.

## Consequences
- The proof is a change seen by a separate read, not the reply to the write.
- APIs that update through `PUT` or `POST`, or that need other fields in the
  body, are not covered: a miss, never a false finding.
- Side effects outside the object (an email, a log entry, a webhook) cannot be
  undone. The README says so.
- The audit log holds the original value of the tested fields.
- `allow_destructive` had no effect before. A file that already sets it still
  changes nothing without a `mass_assignment` entry.
