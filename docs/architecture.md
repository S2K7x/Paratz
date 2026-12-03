# Architecture

This is the target design. v0.2 implements the spine (coordinator, ephemeral
workers, scope, an HTTP tool, a deterministic validator, reporting) with the
SQL-injection class wired end to end; later versions fill in the rest.
Rationale and sources are in `research/03-architecture-and-techniques.md` and
`research/08-project-merge.md`.

## Shape

```
          rules of engagement (scope, impact, authorization)
                              │
                     ┌────────▼─────────┐
                     │   Coordinator    │  persistent; holds the global view,
                     │  (decision loop) │  prioritizes, dispatches, de-dups,
                     └───┬─────────┬────┘  requires consensus (XBOW-style)
         dispatch │     │         │     │ debrief (deterministic)
                  ▼     ▼         ▼     ▼
             short-lived worker agents (one objective each, fresh context)
             recon/map │ exploit:IDOR │ exploit:SQLi │ exploit:XSS │ ...
                  │           │            │             │
                  ▼           ▼            ▼             ▼
                    Tools (in the Sandbox): HTTP proxy, headless
                    browser, HTTP client, PoC runtime — via MCP
                              │
                   ┌──────────▼───────────┐
                   │  Validators (per class)  deterministic proof:
                   │  OOB canary, A/B accounts, known-value extraction
                   └──────────┬───────────┘
                              ▼
            Findings (only EXPLOITED are reported) → Report + SARIF
                              │
                         Audit log (every decision/action)
```

## Components (map to the code in `src/paratz/`)

- **Coordinator** (`coordinator.py`): persistent orchestrator. Authorizes the
  target, maps the surface, spawns one ephemeral worker per injection point,
  collects proven findings. (Consensus and de-dup land in v0.3.)
- **Worker agents** (`agents/`): short-lived, single objective, fresh context,
  retired after the mission — so bad assumptions don't accumulate (XBOW).
  `MapperAgent` (surface), `SqliAgent` (one injection point).
- **HTTP client** (`http.py`): the tool workers use to reach a target. The live
  client tags its traffic and honours the RoE rate limit; an in-process client
  lets the suite drive a worker against a fixture with no sockets.
- **Validators** (`validators/`): deterministic, non-LLM experiments that
  confirm a candidate is really exploitable — the core trust mechanism.
  `SqliValidator` uses a reproducible boolean-based differential oracle.
- **Sandbox** (`sandbox/`): isolated execution for tools. Target: ephemeral
  Docker container, repo mounted read-only, no host Docker socket, egress
  filtered to scope. v0.1: `NoopSandbox` (runs nothing).
- **LLM provider** (`llm/`): model-agnostic interface; per-task routing later.
  v0.1: `StubProvider` (offline).
- **Scope / RoE** (`scope.py`, `roe.py`): deny-by-default authorization enforced
  in code.
- **Findings / SARIF / report / audit** (`findings.py`, `sarif.py`,
  `report.py`, `audit.py`).

## Key principles

1. **Prove before report.** Only `Status.EXPLOITED` findings are reported.
2. **Break work into verifiable steps**, each checked (XBOW).
3. **Deterministic validation**, not an LLM, confirms exploitability.
4. **Scope enforced in code**, before any agent acts — not just in a prompt.
5. **Model-agnostic**; local open-weight models must work.
6. **Everything audited.**
