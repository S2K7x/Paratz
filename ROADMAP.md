# Roadmap

High-level direction. Details and gates are in `docs/DEVELOPMENT-PLAN.md`.

## Now — foundation (done)
- v0.1 skeleton: CLI, rules of engagement, deny-by-default scope, findings model
  (prove-before-report), SARIF, audit log, coordinator + mapper, safe stubs.
- Project set up: AGPL-3.0, governance, CI, PRD, architecture, ADRs, threat model.

Positioning: open-source, local-first, evidence-driven — best at proving
**authorization and business-logic flaws in web apps and APIs** (D10).

## Next — baseline (Phase 2, step 1)
- Scan Juice Shop and crAPI with Paratz v0.3 and record what it finds and
  misses (Phase 7 metrics). Every later version must beat this baseline.

## Then — MVP (v0.2 → v0.8)
- v0.2 [done]: coordinator + ephemeral workers; SQLi proven end to end.
- v0.3 [done]: IDOR (A/B accounts), XSS (headless browser), consensus, dedup,
  per-task model routing; local UI with plan approval, live run and stop.
- v0.4: discovery & sessions — crawler (forms, JS routes, XHR/fetch), request
  bodies (form + JSON) as test inputs, scripted login per account.
- v0.5 [done]: API engine — OpenAPI import, N-role authorization matrix (BOLA +
  privilege escalation and missing login, for `GET`), mass assignment (`PATCH`),
  GraphQL (per-object and per-field authorization, queries only).
- v0.6 [done]: SARIF/GitHub Action/severity gate; fix re-test by replaying the proof.
- v0.7: white-box (source + live reconciliation, Shannon-style).
- v0.8: advanced auth (TOTP/OTP/SSO), memory across runs.
- With the first shell tool (any version): Docker sandbox (limits, egress =
  scope, no host socket) + command checker. Required before 1.0.
- Side by side with Strix, Shannon, PentAGI on the same targets; publish results.

## Later — 1.0 and beyond
- Alpha → beta → RC → 1.0 (signed artifacts, SBOM, SLSA).
- v2 ideas: internal-network runner (Horizon3-style), cloud, mobile, AI/MCP
  targets, web UI, advanced chaining / attack graph, MCP control surface
  (ADR-0008).
