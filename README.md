# Paratz

**Open-source, non-commercial AI penetration testing tool.** Paratz runs
autonomous agents that map an authorized target, find vulnerabilities, **prove**
each one with a reproducible proof of concept, and help fix it. It is built by
**merging the best ideas and code from existing projects** rather than
reinventing the wheel.

> Status: early build. **v0.1 skeleton** is in place and runs offline (no API
> key, no Docker). It performs mapping only and ships **no real exploitation
> yet** — exploitation lands in later versions per the plan.

The project language is **English**.

## Quick start

```bash
# tests (standard library only — nothing to install)
PYTHONPATH=src python -m unittest discover -s tests -v

# create a rules-of-engagement file, then scan an AUTHORIZED target
PYTHONPATH=src python -m paratz init-roe
PYTHONPATH=src python -m paratz scan --target http://localhost/ --roe paratz.roe.json
```

Only test systems you are authorized to test — see [RESPONSIBLE_USE.md](RESPONSIBLE_USE.md).
Paratz refuses to run without a rules-of-engagement file and enforces its scope
(deny-by-default) in code.

## How it is built

| Doc | What |
|---|---|
| [docs/PRD.md](docs/PRD.md) | Product requirements for the 1.0 target |
| [docs/architecture.md](docs/architecture.md) | Coordinator + ephemeral workers + validators |
| [docs/adr/](docs/adr/) | Architecture decisions (base, language, license, models, sandbox, findings) |
| [docs/threat-model.md](docs/threat-model.md) | Threats to Paratz itself and the controls |
| [docs/DEVELOPMENT-PLAN.md](docs/DEVELOPMENT-PLAN.md) | The pipeline, phase by phase, with gates |
| [DECISIONS.md](DECISIONS.md) | Project decisions |
| [ROADMAP.md](ROADMAP.md) | High-level direction |

## Research

The `research/` folder holds the market and open-source study Paratz is based on
(competitors, open-source projects, architectures, validation techniques,
market, legal, and the merge matrix). Start with
[`research/00-summary.md`](research/00-summary.md).

## Code layout

```
src/paratz/        core package (coordinator, scope, roe, findings, sarif, audit, http)
  llm/             model-agnostic provider interface (+ offline stub)
  sandbox/         isolated tool execution (+ safe no-op)
  agents/          worker agents (mapper, sqli)
  validators/      deterministic prove-before-report checks (sqli)
tests/             standard-library unit tests (+ in-process vulnerable fixture)
docs/              PRD, architecture, ADRs, threat model, plan
```

## License

[AGPL-3.0-or-later](LICENSE). See [docs/adr/0003-license-agpl.md](docs/adr/0003-license-agpl.md)
for why, and [THIRD_PARTY.md](THIRD_PARTY.md) for reused code.
