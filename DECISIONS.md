# Decisions

Log of decisions taken. Detailed architecture decisions live in `docs/adr/`.

| # | Date | Decision | Status |
|---|---|---|---|
| D1 | 2026-12-03 | Paratz is **open source** and **not commercialized** (by us). | Decided |
| D2 | 2026-12-03 | **Don't reinvent the wheel**: merge features, architecture and logic from existing projects and optimize them (see `research/08-project-merge.md`). | Decided |
| D3 | 2026-12-03 | Follow a professional development pipeline (`docs/DEVELOPMENT-PLAN.md`). | Decided |
| D4 | 2026-12-03 | **License: AGPL-3.0-or-later** — the only license that lets us reuse Strix (Apache) + PentAGI (MIT) + Shannon (AGPL) and that blocks a closed SaaS fork. See ADR-0003. | Decided |
| D5 | 2026-12-03 | **New Python skeleton** that reuses modules/ideas from existing projects (not a fork). See ADR-0001/0002. | Decided |
| D6 | 2026-12-03 | **v1 scope: web apps and APIs.** Internal network, mobile, smart contracts are post-1.0. | Decided |
| D7 | 2026-12-03 | **Model-agnostic via LiteLLM**, local open-weight models supported; offline stub for tests. See ADR-0004. | Decided |
| D8 | 2026-12-03 | **Project language is English** (code, docs, issues). Existing French research notes pending translation. | Decided |
| D9 | 2026-12-08 | **Reprioritize after v0.3:** baseline scan first (Juice Shop, crAPI); v0.4 = discovery & sessions (crawler, request bodies, scripted login); v0.5 = API engine (OpenAPI, N-role authorization matrix, mass assignment, GraphQL); white-box → v0.7; advanced auth + memory → v0.8. The Docker sandbox + command checker land with the first agent that runs a shell tool, not on a fixed version. See `docs/DEVELOPMENT-PLAN.md`. | Decided |
| D10 | 2026-12-08 | **Positioning:** open-source, local-first, evidence-driven; our niche is proving authorization and business-logic flaws in web apps and APIs. No feature race with commercial platforms. | Decided |

D4–D7 were confirmed when the build started on the recommended path. They are
revisitable via a new ADR if Phase 2 validation gives a reason to change course.
