# Roadmap

High-level direction. Details and gates are in `docs/DEVELOPMENT-PLAN.md`.

## Now — foundation (done)
- v0.1 skeleton: CLI, rules of engagement, deny-by-default scope, findings model
  (prove-before-report), SARIF, audit log, coordinator + mapper, safe stubs.
- Project set up: AGPL-3.0, governance, CI, PRD, architecture, ADRs, threat model.

## Next — validation (Phase 2)
- Stand up a vulnerable-app lab (Juice Shop, DVWA, crAPI) + XBOW benchmarks.
- Run Strix, Shannon, PentAGI side by side; pick what to port; test a few models
  (one closed, one local).

## Then — MVP (v0.2 → v0.7)
- v0.2: coordinator + ephemeral workers; first class (SQLi) proven end to end
  with a deterministic validator + report.
- v0.3: IDOR (A/B accounts) and XSS (headless browser); consensus; dedup.
- v0.4: per-task model routing (optional hosted "head" model such as Claude +
  local workers; offline by default); full guardrails (command checker, impact
  levels, kill switch); proposed MCP control surface (ADR-0008).
- v0.5: white-box (source + live reconciliation, Shannon-style).
- v0.6: SARIF/GitHub Action/severity gate; fix re-test by replaying the PoC.
- v0.7: advanced auth (TOTP/OTP/SSO), memory, editable threat model.

## Later — 1.0 and beyond
- Alpha → beta → RC → 1.0 (signed artifacts, SBOM, SLSA).
- v2 ideas: internal-network runner (Horizon3-style), cloud, mobile, AI/MCP
  targets, web UI, advanced chaining.
