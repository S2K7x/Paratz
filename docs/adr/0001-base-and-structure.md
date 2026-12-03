# ADR-0001: New skeleton rather than forking one project

- Status: Accepted
- Date: 2026-12-03

## Context
We decided to merge existing projects (Strix, PentAGI, Shannon, Cairn, …) rather
than reinvent the wheel. We must choose a base: fork one, or build a new
skeleton that reuses their modules and ideas. Each project has a different
language, license, and scope (`research/08-fusion-des-projets.md`).

## Decision
Build a **new, small skeleton** that we own, and reuse existing modules/ideas
into it over time. The skeleton defines clean interfaces (coordinator, agent,
validator, sandbox, LLM provider) so ported pieces slot in behind them.

## Consequences
- Clean architecture (persistent coordinator + ephemeral workers, XBOW-style);
  the validation gate (Shannon-style) is first-class from day one.
- More upfront work than a fork; we must integrate, not inherit.
- Licensing stays clean: AGPL-3.0 lets us absorb Apache/MIT/AGPL code
  (see ADR-0003); each port recorded in `THIRD_PARTY.md`.
