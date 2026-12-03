# Directions for Paratz

> **Update 2026-12-03:** decided — **open-source, non-commercial** project, built
> by **merging** existing projects. See `DECISIONS.md`,
> `08-project-merge.md` and `../docs/DEVELOPMENT-PLAN.md`. The "price" angles
> below no longer apply.

## Observation

- The market is **crowded and heavily funded** (Aikido $4B, Horizon3 $2B, XBOW
  $1B, Tenzai $75M seed) and open source is already very good (Strix ~79k ⭐,
  Shannon ~53k ⭐).
- The building blocks (agents + Docker + Playwright + LLM) are commoditized;
  generic coding agents already do a lot.
- The difference is made on: **reliable validation**, **context quality** (code,
  specs, business logic), **guardrails**, **deliverables** (compliance reports,
  fix PRs), **price** and **niche**.

## Possible positioning angles

1. **Francophone / European market**: reports in French, EU hosting, GDPR,
   deliverables aligned with ISO 27001, NIS2, DORA, PASSI/ANSSI. Few players
   target this explicitly.
2. **Low-price SMB / startups**: usage-based model like BugBunny, free start,
   "auditor" report for SOC 2 / ISO.
3. **Self-hosted / sovereign**: local open-weight models (GLM, Qwen, DeepSeek),
   air-gapped — which only Aikido Machine and enterprise offers provide.
4. **Technical niche**: API/GraphQL, AI/MCP apps, multi-account business logic
   (IDOR/authz), mobile…
5. **Hybrid AI + human**: the AI finds and proves, a human pentester (FlySec
   style) validates and signs off — answering the drop in trust toward "100%
   autonomous."

## MVP sketch (concept, no code)

- **Inputs:** URL + (optional) repo + OpenAPI spec + 2 test accounts.
- **Pipeline:** domain ownership check → app map → editable threat model →
  agents per vuln class (authz/IDOR, injection, XSS, SSRF, authn) →
  **deterministic validators per class** (canaries, OOB server, A/B accounts) →
  report.
- **Sandbox:** ephemeral container per scan, egress filtered to scope, repo
  read-only.
- **Outputs:** PDF/Markdown report (EN+FR), SARIF, fix PR, re-test by PoC replay.
- **CI:** GitHub Action on PR (quick scan scoped to the diff).
- **Guardrails:** non-destructive by default, approval before escalation, kill
  switch, audit log.

## Open questions

- ~~Open source or closed?~~ → open source, non-commercial. License: AGPL-3.0
  recommended (to confirm).
- ~~Existing base or from scratch?~~ → merge of existing projects; exact form to
  decide (ADR-0001).
- Which models: closed APIs (risk of cyber refusal) or self-hosted open-weight?
- Which users to target first (developers, students, researchers, small teams)?
- Benchmarks to measure our progress: XBOW (104 challenges), an in-house
  vulnerable-app bench (Juice Shop, DVWA, crAPI…), BountyBench/CyberGym.
- Legal framework (ToS, authorization, professional liability insurance).

## Topics to dig into next

- Read the Doyensec Aikido-vs-XBOW comparison and the
  `shannon-xbow-aikido-benchmark.md` doc.
- Technical posts: XBOW "200 zero-days, zero false positives," Cantina "AI vs
  human pentest benchmark" and "Apex vs Claude/Codex."
- ~~RunSybil, Horizon3 NodeZero~~ (see `01b`); Pentera, Hadrian not studied.
- Shannon page (shannon-ai.com, 403) and the Black Hat talk PDF (too large): to
  retrieve another way.
