# ADR-0007: Per-task model routing (optional "head" model)

- Status: Accepted
- Date: 2026-12-07

## Context
ADR-0004 made Paratz model-agnostic and promised per-task routing. The
coordinator does the hard reasoning (plan, prioritize, judge a worker's logic),
while workers grind one objective each and are proven by a deterministic
validator regardless of which model produced the idea. This is a natural
"strong model plans, cheap models execute" split — a user may want a powerful
hosted model such as Claude as the **head** (coordinator) and local open-weight
models as the **workers** (the departments), or run everything locally, or run
fully offline.

The hard constraint: Paratz's offline, no-API-key promise (README, ADR-0004) must
survive. Powering up with a hosted model is an **upgrade, never a requirement**.

## Decision
Route each LLM call by a **task role** (`llm.Role`): `coordinator`,
`worker:<class>`, `code`, with a `default`. A `RoutingProvider` holds one
sub-provider per role and resolves exact role → family (`worker`) → default.
Providers are built by `llm.build_provider` from, in order:

1. an explicit models file (`--models`, `paratz.models.json`) — authoritative;
2. `PARATZ_*` environment variables (one-variable "power up");
3. otherwise the offline `StubProvider` (unchanged default).

Hosted models reach the network through the LiteLLM-backed provider, imported
**lazily** so the core and the test suite need nothing installed. **API keys are
never stored in the config file** — a spec names the env var holding its key
(e.g. `ANTHROPIC_API_KEY`), read at call time. The chosen routing is written to
the audit log at `run_start`.

## Consequences
- "Claude as the head, local models as workers" is a config choice, not a code
  change: `PARATZ_COORDINATOR_MODEL=anthropic/claude-...` and workers stay local.
- Offline-first is intact: no config → deterministic stub, no key, tests green.
- A committed/shared models config carries no secret.
- Validators remain the trust boundary: a stronger head does not relax
  "prove before report". Scope is still enforced in code (ADR/threat model),
  independent of which model is driving.
- Still future work: a per-run model benchmark, and cost/latency accounting.
