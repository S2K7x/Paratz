# Paratz — Product Requirements (v1 target)

Status: draft (Phase 3). This defines what Paratz 1.0 should be. It will evolve.

## Vision

An open-source, non-commercial AI penetration testing tool that **finds, proves,
and helps fix** web/API vulnerabilities, by merging the best of existing projects
(see `research/08-fusion-des-projets.md`). Its defining trait, like the best
tools on the market, is **trust**: it only reports what it has proven with a
reproducible proof of concept.

## Who it is for

Developers, small security teams, students, and researchers who want to test
**their own** or otherwise authorized applications — locally or in CI — without
paying for a commercial platform or standing up a full consultancy engagement.

## Problems it solves

- Scanners produce noise (false positives); Paratz proves findings.
- Commercial AI pentesters are powerful but closed and expensive.
- Running a safe, authorized, auditable autonomous test is hard to set up.

## Functional requirements (MoSCoW)

**Must (1.0)**
- CLI. Target = a URL; optional source repo.
- Mandatory rules of engagement; deny-by-default scope enforcement in code.
- At least three vulnerability classes proven end to end: access control / IDOR,
  SQL injection, reflected/stored XSS.
- Deterministic validators per class (a finding is reported only if proven).
- Markdown report + SARIF 2.1.0 output; append-only audit log.
- Docker sandbox for tools; non-destructive by default.
- Model-agnostic via a provider interface (LiteLLM), local models supported.

**Should**
- White-box mode: read source to guide attacks on the live app (Shannon-style
  reconciliation).
- GitHub Action (scan on PR, scoped to the diff) with the SARIF upload and a
  severity gate.
- Re-test a fix by replaying the original PoC.

**Could**
- Web UI, memory across runs, AI-assisted fix (PR / prompt for a coding agent),
  consensus across multiple agents.

**Won't (1.0)**
- Internal-network pentesting, mobile apps, smart contracts, DoS/destructive
  testing.

## Non-functional requirements

- **Safety first:** scope, impact levels, kill switch, audit log, rate limits.
- **Runnable offline** at the core; heavy integrations optional.
- **Low cost:** token-efficient; works with local open-weight models.
- **Measurable:** every release scored on a vulnerable-app test bench and the
  XBOW benchmark, always compared to a same-model generic-coding-agent baseline.

## Success criteria

- On the test bench, proves real vulnerabilities with a low false-positive rate
  and beats the generic baseline.
- A new user can go from install to an authorized scan in minutes.
- No reported case of Paratz acting outside its authorized scope.
