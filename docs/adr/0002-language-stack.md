# ADR-0002: Python for the core

- Status: Accepted
- Date: 2026-12-03

## Context
Sources span languages: Strix (Python), PentAGI (Go), Shannon (TypeScript). We
need one core language.

## Decision
**Python** for the core. It is the language of Strix and most of the
security/LLM ecosystem (LiteLLM, tooling), and keeps the barrier to contribution
low. We may shell out to or port logic from Go/TS components, but the
coordinator and interfaces are Python.

## Consequences
- Easy reuse of Strix and Python security libraries; LiteLLM for model-agnostic
  access.
- Porting Shannon (TS) / PentAGI (Go) logic means reimplementation, not import.
- Core keeps to the standard library where possible; heavy deps are optional
  extras so the tool runs offline in tests (see pyproject extras).
