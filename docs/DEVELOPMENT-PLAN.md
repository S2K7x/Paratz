# Paratz development plan

Applies the professional lifecycle (see `research/07-development-lifecycle.md`)
to Paratz: an open-source, non-commercial AI pentester built by **merging** the
best existing projects (`research/08-project-merge.md`). No calendar dates;
we advance phase by phase. Each phase has an **exit gate**.

```
Phase 0  Idea                      [done]
Phase 1  Discovery / research      [done]  -> research/
Phase 2  Validation (PoC, go/no-go)[next]
Phase 3  Scoping (PRD, MVP)        [done]  -> docs/PRD.md
Phase 4  Design (arch, ADRs, threat model) [done] -> docs/
Phase 5  Project setup (repo, CI, governance) [done]
Phase 6  Iterative build -> MVP (v0.x) [in progress: v0.4]
Phase 7  Tests & benchmark bench
Phase 8  Alpha -> Beta -> RC
Phase 9  Launch 1.0
Phase 10 Operations (community)
Phase 11 Maintenance
Phase 12 Evolution (v2: internal network, ...)
Phase 13 End of life
```

Note: Phases 3–5 were done alongside starting the v0.1 build, because the
decisions were already clear from the research. Phase 2 (comparing the existing
tools hands-on) remains, and will confirm or adjust D4–D7.

## Phase 0 — Idea [done]
"An open-source AI pentester that finds, proves, and helps fix vulnerabilities,
reusing the best of what exists."

## Phase 1 — Discovery [done]
14 players studied; techniques, market, legal (`research/`).
Gate: we know the landscape and what to reuse. Met.

## Phase 2 — Validation [next]
Without writing the real engine, confirm the approach holds.
- Stand up a lab of vulnerable apps (Juice Shop, DVWA, crAPI) + XBOW benchmarks.
- Run Strix, Shannon, PentAGI side by side; compare findings, false positives,
  token cost, runtime, code quality.
- Try 2–3 models (one closed, one local) to see which accept offensive tasks.
- Confirm D4–D7.
- Deliverable: `research/09-hands-on-comparison.md`.
- Gate: go/no-go + what to port decided.

## Phase 3 — Scoping [done]
PRD, MoSCoW, MVP defined in `docs/PRD.md`. Roadmap in `ROADMAP.md`.

## Phase 4 — Design [done]
`docs/architecture.md`, ADR-0001..0006, `docs/threat-model.md`.

## Phase 5 — Project setup [done]
Repo, AGPL-3.0, governance (`CONTRIBUTING`, `CODE_OF_CONDUCT`, `SECURITY`,
`MAINTAINERS`, `RESPONSIBLE_USE`, `THIRD_PARTY`), issue/PR templates, CI
(unittest on 3.11–3.13 + ruff). Gate: a hello-world passes CI. Met (v0.1 tests).

## Phase 6 — Iterative build -> MVP
Small increments, each runnable. Order:

| Version | Content | Reuses |
|---|---|---|
| **v0.1** [done] | CLI + RoE + deny-by-default scope + findings model + SARIF + audit + coordinator + mapper; safe stubs (offline) | Strix, PentAGI, XBOW idea, Shannon rule |
| **v0.2** [done] | Real coordinator + ephemeral workers; SQLi end to end with a deterministic boolean-differential validator; HTTP client (tagged, rate-limited); report. Tested offline against an in-process vulnerable fixture | XBOW (idea), Shannon |
| **v0.3** [done] | IDOR (A/B accounts) + XSS (headless browser); consensus; dedup | RunSybil, BugBunny, XBOW |
| **v0.4** [next] | Full guardrails: command checker, impact levels, kill switch, rate limiting | XBOW, Aikido, Cantina |
| v0.5 | White-box: source analysis + reconciliation with live | Shannon |
| v0.6 | GitHub Action, severity gate; fix re-test by replaying the PoC | Shannon, Strix, Cantina |
| v0.7 | Advanced auth (TOTP/OTP/SSO), memory, editable threat model | RunSybil, PentAGI, Cantina |

Every version is scored on the bench (Phase 7); never regress.

**v0.3 shipped (0.3.0).** All four slices landed and are proven offline and
deterministically: (1) IDOR with A/B accounts — a cross-account differential
validator (CWE-639), an ephemeral `IdorAgent`, an `Account` model in the RoE,
per-request auth headers on the `HttpClient`, and coordinator wiring that probes
attacker/victim object pairs when two or more accounts are authorized; (2)
reflected XSS proven by **execution** in a headless browser (CWE-79) with an
in-process `BrowserProbe` stand-in so the suite needs no browser, plus an opt-in
real-Chromium integration test; (3) multi-agent **consensus** (quorum over
repeated runs, `confidence = agreements / runs`); and (4) cross-source
**de-duplication** by finding signature. An optional per-task model head
(ADR-0007) and model-guided detection steps for recon/SQLi/IDOR/XSS landed
alongside — each one can only *suggest*, with deterministic validators still
doing all the proving, so the model can never create a false positive. Offline
stub behaviour is unchanged.

**v0.4 next.** Full guardrails: a command checker, explicit impact levels, a kill
switch, and a rate-limiting policy — hardening the safety envelope before the
engine grows further.

## Phase 7 — Tests & benchmark bench (continuous from v0.2)
Unit/integration tests; engine bench (vulnerable lab + 104 XBOW challenges, then
BountyBench/CyberGym). Track: validated findings, **false-positive rate**, token
cost, runtime. Always compare to a same-model generic-coding-agent **baseline**.
Pentest Paratz itself.

## Phase 8 — Pre-releases
Alpha (us + trusted testers, labs only) -> public Beta (experimental) -> RC
(feature freeze, bugfix only).

## Phase 9 — Launch 1.0
SemVer tag, `CHANGELOG`, full docs, **signed artifacts + SBOM + SLSA**, announce.

## Phase 10 — Operations (community)
Issue/PR triage, discussions, handle Paratz security reports (`SECURITY.md`),
watch for abuse; ~90-day hardened stabilization after 1.0.

## Phase 11 — Maintenance
Corrective (bugs), adaptive (new LLMs/tools/provider policies), perfective
(speed, cost, UX), preventive (deps via Dependabot/Renovate, tech debt). Track
upstream Strix/Shannon/PentAGI to pull improvements. Re-run the benchmark
regularly — a new model can change everything.

## Phase 12 — Evolution
RFC process for big features; public roadmap. v2: internal network runner
(Horizon3-style), cloud, mobile, AI/MCP targets, web UI, advanced chaining.
Major versions with migration guides and a deprecation policy.

## Phase 13 — End of life
Announce end of support, final release, archive the repo, point to alternatives.

## Next concrete action
**Phase 6, v0.4**: full guardrails — a command checker (deny destructive/noisy
actions by default), explicit impact levels with a gate, a kill switch, and an
enforced rate-limiting policy — all tested offline and deterministically.

In parallel, **Phase 2** still stands: stand up the lab and run Strix, Shannon,
PentAGI side by side, then confirm D4–D7.
