# Paratz — Feature blueprint: the full mix of all competitors

> **What this is.** A single design that takes the best idea from every player we
> studied (`research/01`, `research/01b`, `research/03`) and folds it into one
> coherent product — then filters each idea against Paratz's identity:
> **open-source, non-commercial, CLI-first, self-hostable, local models**.
>
> Each feature carries a fit tag:
> - **NOW** — belongs in the 1.0 line we are already building (`docs/PRD.md`).
> - **LATER** — right for Paratz, but after 1.0 (v1.x / v2).
> - **OUT** — against our scope or identity; we deliberately decline it, and say why.
>
> This is the "what". The "how it looks" is `02-ux-ui.md`; the "how it's built"
> is `03-architecture-full.md`.

---

## 0. The one-paragraph synthesis

Every serious competitor has converged on the same spine:
**Connect → Learn → Map → Threat-model → Attack (parallel agents) → Prove →
Report → Fix → Re-test → Continuous.** They differ on three axes only: how hard
they **validate** (the real moat), how much **context** they read (white vs
black box), and how they **package** the result (reports, PRs, integrations,
price). Paratz's mix keeps the whole spine, bets the house on **deterministic
validation** and **self-hostable context**, and drops everything that only makes
sense for a funded SaaS (per-seat billing, managed consultancy, internal-network
red teaming).

---

## 1. Inputs & connect  *(who gives the tool what)*

| Idea | Who does it | Paratz | Notes |
|---|---|---|---|
| Target = a URL, authenticated or not | XBOW, all | **NOW** | Core. Already in PRD. |
| Optional source repo (white box) | Shannon, Aikido, Cantina, Parameter | **NOW** (v0.5) | Read-only mount; biggest quality lever per research §3. |
| OpenAPI / GraphQL / gRPC spec as a map seed | Parameter, XBOW | **NOW→LATER** | OpenAPI now; GraphQL/gRPC later. |
| 2+ test accounts (A/B) for authz/IDOR | BugBunny, RunSybil | **NOW** | Already modelled in RoE (`Account`), used by IDOR validator. |
| Architecture notes / docs / "knowledge pages" | XBOW, Tenzai | **LATER** | Free-text business context fed to the coordinator. |
| Cloud account credentials (AWS/IAM) | BugBunny, AWS, RunSybil | **OUT (1.0)** | Cloud/infra pentest is out of our 1.0 scope. |
| Domains for external asset discovery | Parameter (Watchtower), BugBunny | **LATER** | Subdomain/asset recon as an opt-in pre-step. |
| Mobile app binary, smart contracts, blobs | BugBunny, Tenzai, Cantina | **OUT** | Explicitly "Won't" in PRD. |

**Paratz input model:** one `scan` takes a URL + an RoE file; everything else
(repo, spec, accounts, notes) is optional enrichment that deepens the run. The
more context, the deeper it goes — XBOW's "runs without context, better with it".

---

## 2. Learn & Map  *(building a model of the target)*

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| Live endpoint map, far beyond what the team expects | XBOW ("530 where 15 expected") | **NOW** | `MapperAgent` exists; deepen it. |
| Reconcile code ↔ live app (two streams) | Shannon | **NOW** (v0.5) | Code generates hypotheses; live confirms. |
| Viewable app model (purpose, stack, surface) | RunSybil | **LATER** | Expose the map as an artifact the user can read/edit. |
| Inventory refreshed on each release | BugBunny | **LATER** | Ties into continuous mode. |
| Auth-pattern learning & reuse across runs | RunSybil | **LATER** | Remember how to log in; part of memory. |
| Advanced auth: TOTP, magic link, OTP, SSO/Okta | RunSybil | **LATER** (v0.7) | Password + header/token now; the rest later. |

---

## 3. Threat model  *(what to test, decided before attacking)*

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| Generate an **editable** `threat_model.md` before the scan | Cantina, Tenzai | **NOW→LATER** | Generate now (even if rule-based); make it human-editable in v0.7. This is a signature trust feature — the user sees and steers the plan. |
| Start from OWASP Top 10, then customise from code/docs | AWS | **NOW** | Our class list (IDOR, SQLi, XSS…) is the seed. |
| Prioritise by business impact | Horizon3, Tenzai | **LATER** | Needs business context input. |
| Attack-path / ATT&CK graph | Horizon3 | **OUT (1.0)** | Network/lateral movement is v2. |

**Paratz stance:** the threat model is the user's **consent surface** — it is
where an open-source tool earns trust that a black-box SaaS can't. Generate it,
show it, let the user cut items, *then* run. (See UX doc, screen 3.)

---

## 4. Attack  *(the agent swarm)*

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| Persistent **coordinator** + short-lived **workers** (fresh context, one objective, retired to avoid bias) | XBOW | **NOW** | This is already our architecture. |
| One agent per vector, in parallel | Aikido, Parameter ("hundreds") | **NOW** (bounded) | Parallel, but bounded by a budget — we are not a funded swarm. |
| Specialist hierarchy per domain (auth, logic, injection…) | RunSybil, PentAGI, Strix | **NOW** | Our `agents/` map onto this. |
| **Consensus**: an area "covered" only after ≥N agents | XBOW ("~4") | **NOW** (v0.3) | Already planned this version. |
| Chaining / escalation (browser → DB) | Tenzai, RunSybil, XBOW | **LATER** | Powerful but risky; gated behind explicit opt-in + guardrails. |
| Business-logic focus | Tenzai | **LATER** | Hardest class; needs context + chaining. |
| Vuln classes: **IDOR/authz, SQLi, XSS** | all | **NOW** | The three PRD "Must" classes. |
| SSRF, auth(n) flaws, injection family | most | **NOW→LATER** | SSRF via OOB validator next; then broaden. |
| Prompt injection / tool abuse on **AI/LLM/MCP apps** | Parameter, Aikido, Tenzai, Bishop Fox | **LATER** | A natural, trendy niche for us (`research/06` angle 4). Strong candidate for a flagship v1.x class. |
| Test new CVEs as published (KEV) | BugBunny, Horizon3 | **OUT (1.0)** | Feed-driven; better suited to a funded service. |
| Internal network, AD, lateral movement, phishing, EDR | Horizon3, Tenzai | **OUT** | v2 at the earliest; PRD "Won't". |

---

## 5. Prove & Validate  *(the moat — spend the most design here)*

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| **Agent supplies proof; non-AI code verifies it** | XBOW, Shannon | **NOW** | The core principle, already in code (`validators/`). |
| **No exploit, no report** — drop the unproven | Shannon, Aikido, Parameter, RunSybil | **NOW** | Only `Status.EXPLOITED` is reported. |
| Validate **at each step**, not just the end | XBOW | **NOW** | "Break into verifiable bites." |
| Deterministic per-class oracles: OOB canary (SSRF/XSS), A/B account read (IDOR), known-value extraction (SQLi), nonce write/read (RCE) | XBOW, research §2 | **NOW→LATER** | SQLi+IDOR done; XSS (exec context) in v0.3; SSRF/RCE later. |
| Reproduce N times on a clean session | BugBunny (3/3), RunSybil | **NOW** | Re-run the validator on a fresh session; record the count. |
| Multi-stage triage: critique → reproduce → FP-triage → **dedup** | RunSybil | **NOW** (v0.3) | Dedup + consensus this version. |
| Confidence score per finding (e.g. 0.99) | Cantina | **LATER** | We prefer a binary "proven" gate; a score is secondary. |
| Separate validation **pass/agent** distinct from the attacker | Aikido, Parameter | **NOW** | Validator is non-LLM and separate by design. |
| Human-in-the-loop review before the user sees it | XBOW, Bishop Fox | **LATER** | Optional "needs human sign-off" flag; answers the trust-drop finding (`research/00` §9). |

**Paratz stance:** validation is deterministic and **inspectable** — the user
(and any contributor) can read the exact experiment that proved a bug. That
auditability is something no closed competitor offers and is our strongest claim.

---

## 6. Report & deliverables

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| Per-finding: request/response, repro steps, impact, fix, **full decision log** | XBOW, RunSybil | **NOW** | Decision log = our audit trail per finding. |
| **Recorded PoC** (code + terminal/browser replay) | Cantina, BugBunny | **NOW→LATER** | Replayable script now; recorded video later (needs UI). |
| CVSS 3.1 + CWE per finding | RunSybil | **NOW** | Cheap, expected, add it. |
| SARIF 2.1.0 output | Shannon | **NOW** | Done. |
| Markdown report | all OSS | **NOW** | Done. |
| Finding states: Verified / Accepted / Pending / Invalid / Dismissed | Cantina | **LATER** | Needs persistence/UI; triage workflow. |
| **Auditor reports**: SOC 2 / ISO 27001 / PCI 11.4 / HIPAA | Parameter, Aikido | **LATER** | EU angle: ISO 27001, NIS2, DORA, PASSI/ANSSI (`research/06` angle 1). Templates, not certification. |
| Letter of attestation | Aikido | **OUT** | Requires an accredited human signer; we're not a consultancy. |
| Bilingual EN + FR reports | — (our niche) | **LATER** | Francophone/EU differentiator. |
| Exec / customer / remediation report tiers | Parameter, Aikido | **LATER** | One good report first; tiers later. |
| Protected share links | Cantina | **OUT** | SaaS hosting feature; not for a self-hosted CLI. |
| "Saturation" curve — how many bugs likely remain | Cantina | **LATER** | Nice signal; low priority. |

---

## 7. Fix & re-test  *(close the loop)*

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| **Replay the original PoC against the fix** | Cantina, Aikido, AWS | **NOW** (v0.6) | Our re-test = re-run the deterministic validator. Clean fit. |
| "Fix with AI": generate a prompt/command for Claude Code / Codex / Cursor, pulled via **MCP** | RunSybil | **LATER** | We expose findings over MCP; a coding agent fixes locally. Very on-brand (model-agnostic, local). |
| Auto-open a fix **PR** | Cantina, BugBunny, Aikido, Parameter | **LATER** | Opt-in; a suggested diff, never auto-merge. |
| Systemic fixes (one change kills many paths) | Horizon3 | **LATER** | Needs graph; later. |
| WAF rule as an immediate mitigation, then permanent fix | Tenzai | **LATER** | Suggest a mitigation alongside the fix. |

---

## 8. Continuous & CI/CD

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| **GitHub Action**: scan on PR, scoped to the diff | Strix, Shannon, AWS | **NOW** (v0.6) | With SARIF upload + severity gate counting only *exploited* findings. |
| Severity gate blocks the merge | Shannon | **NOW** (v0.6) | Core CI value. |
| Incremental runs — test only what changed | Tenzai, Strix | **LATER** | Needs diff-aware mapping + memory. |
| Watch GitHub + attack surface daily; schedules | RunSybil, BugBunny, Horizon3 | **LATER** | Continuous mode = a scheduled scan; thin wrapper later. |
| Ticket export: Jira / Linear | Cantina, Parameter, RunSybil, Horizon3 | **LATER** | SARIF + a generic webhook first; specific integrations later. |

---

## 9. Guardrails & safety  *(table stakes — must ship strong)*

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| Scope enforced **at the network level / in code**, deny-by-default | Tenzai, Aikido, XBOW | **NOW** | Already `scope.py` / `roe.py` in code, not just prompt. |
| **Command checker** blocks destructive actions | XBOW | **NOW** (v0.4) | Non-destructive by default. |
| **Safety judge** reviews each action before execution | XBOW | **LATER** | A second check layered on the command checker. |
| Pause before escalation / chaining (opt-in) | Parameter, Aikido, XBOW | **NOW** (v0.4) | No chain/escalate without explicit consent. |
| **Panic button / kill switch** | Aikido, XBOW | **NOW** (v0.4) | Stop everything immediately. |
| Impact levels: off / moderate / deep | XBOW, Aikido | **NOW** (v0.4) | Light vs aggressive. |
| Rate limits, testing windows, one-session-at-a-time | XBOW | **NOW→LATER** | Rate limit now (HTTP client honours it); windows later. |
| Traffic tagging (header marks our requests) | XBOW | **NOW** | HTTP client already tags. |
| Pre-flight checks (ownership / reachability) | Aikido, our MVP | **NOW** | Domain ownership check before any agent acts. |
| **Full audit log**: every decision, assumption, evidence | Tenzai, XBOW, all | **NOW** | Append-only; done. |
| Per-action autonomy policies (read-only default, approvals via Slack/SMS) | Cantina | **LATER** | Approval hook; Slack/SMS is SaaS-shaped, we'd use a generic prompt/webhook. |
| Explicit "this can change/delete data" warning + sample caution prompt | BugBunny | **NOW** | Cheap, honest, fits `RESPONSIBLE_USE.md`. |

---

## 10. Models

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| **Model-agnostic**, per-task routing | AWS, Tenzai, XBOW | **NOW** | `llm/` interface; routing later. |
| Local **open-weight** models (GLM, Qwen, DeepSeek, Kimi) | Strix, Tenzai | **NOW** | A core identity bet — sovereign/self-hosted. |
| Route recon/code/exploit/chaining to the current best | XBOW | **LATER** | Start with one configurable model; route later. |
| Handle providers that **refuse offensive work** | research §6 | **NOW** | Document it; default to local to avoid refusals. |
| Ship our own fine-tuned model | Cantina (Apex Flash) | **OUT** | Far beyond our means and scope. |
| Always benchmark vs a same-model generic-agent baseline | "Baselines" study | **NOW** | In the PRD success criteria. |

---

## 11. Deployment & packaging

| Idea | Who | Paratz | Notes |
|---|---|---|---|
| **CLI**, `pip`/`pipx` install | Strix, Shannon, OSS | **NOW** | Primary surface. |
| Docker sandbox for tools; ephemeral, repo read-only, no host socket | Strix, PentAGI, Shannon, Aikido | **NOW** | In architecture; `NoopSandbox` → real. |
| **Self-hosted / air-gapped**, sovereign | Aikido Machine, PentAGI, Horizon3 OVA | **NOW** | Our natural home; most SaaS can't. |
| Local web UI (optional, self-hosted) | — | **LATER** | PRD "Could". See `02-ux-ui.md`. |
| MCP server to expose findings/tools | Horizon3, RunSybil | **LATER** | Integrates with coding agents + other tools. |
| SaaS / marketplaces / managed service | XBOW, Horizon3, Bishop Fox | **OUT** | Non-commercial; we don't host for others. |
| Per-seat / credits / task-hour billing | all commercial | **OUT** | No billing — it's free and open. |

---

## 12. What we deliberately decline (and why)

Saying no is part of the design. Paratz will **not** do, at least through 1.0:

- **Internal-network / AD / lateral-movement / phishing / EDR testing** (Horizon3,
  Tenzai) — a different, higher-risk product; v2 territory.
- **Mobile, binaries, smart contracts, blockchain** (BugBunny, Cantina, Tenzai) —
  out of our web/API focus.
- **Destructive / DoS testing** — non-destructive by charter (`RESPONSIBLE_USE.md`).
- **Managed human-validation consultancy** (Bishop Fox, FlySec) — we're a tool, not
  a service; though an *optional* human-sign-off flag (§5) borrows the idea.
- **Hosted SaaS, share links, per-seat billing, attestation letters** — against the
  open-source, self-hosted, non-commercial identity.
- **Our own foundation model** — out of means; we stay model-agnostic instead.

---

## 13. The mix in one table (Paratz vs the field)

| Capability | Best-in-class | Paratz's version |
|---|---|---|
| Validation | XBOW (deterministic, per-step) | Deterministic **and inspectable** — read the proof yourself |
| Context | Shannon (code↔live reconcile) | Same, self-hosted; code never leaves your machine |
| Swarm | XBOW coordinator/workers | Same pattern, **budget-bounded** (not a funded swarm) |
| Guardrails | XBOW/Aikido (judge, panic, scope) | Scope **in code**, deny-by-default, panic, full audit |
| Models | AWS/Tenzai (routing, open-weight) | Open-weight **first**; runs offline/air-gapped |
| Reports | Parameter/Aikido (auditor-grade) | ISO 27001 / NIS2 / **FR+EN** templates (later) |
| Fix loop | Cantina/RunSybil (PoC replay, MCP fix) | Validator-replay re-test; MCP fix handoff (later) |
| CI | Shannon/Strix (Action + SARIF gate) | Diff-scoped Action, exploited-only gate |
| Niche | — | **AI/LLM/MCP app testing** + EU/sovereign/self-hosted |
| Price | — | **Free & open (AGPL-3.0)** |

---

## 14. Summary: the three bets

Out of the whole mix, Paratz wins on three things no funded SaaS can copy:

1. **Inspectable deterministic proof** — not "trust our 0.99 score," but "here is
   the script; run it yourself."
2. **Sovereign & offline** — your code and your targets never leave your machine;
   local models; air-gap clean.
3. **Free, open, auditable** — AGPL-3.0, every decision logged, no lock-in.

Everything else in this document is in service of those three.
