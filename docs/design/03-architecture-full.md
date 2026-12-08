# Paratz — Full-mix architecture

> How the product in `01-feature-blueprint.md` is built. This **extends**
> `docs/architecture.md` (the 1.0 spine) toward the full competitor feature set —
> it does not replace it. The spine stays; everything here hangs off it.
>
> Legend matches the blueprint: **NOW** (1.0 line) · **LATER** (v1.x/v2) ·
> grey = out of scope.

---

## 1. The whole shape

```
 ┌─────────────────────────── INPUTS / CONNECT (§2) ───────────────────────────┐
 │ URL · RoE (required) · repo · OpenAPI/GraphQL · A/B accounts · business notes │
 └───────────────────────────────────┬──────────────────────────────────────────┘
                                      ▼
                        ┌──────────── RoE / SCOPE ────────────┐  deny-by-default,
                        │   scope.py · roe.py · authz check    │  enforced in code
                        └──────────────────┬───────────────────┘
                                           ▼
   ┌─────────── CONTEXT LAYER (§3) ───────────┐     ┌────── MEMORY (§7) ──────┐
   │ code reader · spec parser · map · recon  │◄───►│ run store · auth memory │
   │ Shannon-style code↔live reconciliation   │     │ compounding knowledge   │
   └──────────────────┬───────────────────────┘     └──────────┬──────────────┘
                      ▼                                          │
            ┌──────── THREAT MODEL (§4) ────────┐  editable, human-approved
            │ generate plan · user edits/cuts   │  (consent surface)
            └──────────────────┬────────────────┘
                               ▼
      ┌──────────────── COORDINATOR (persistent) ─────────────────┐
      │ global view · prioritise · dispatch · consensus · dedup    │
      │ budget · debrief workers with DETERMINISTIC logic          │
      └───┬───────────────┬───────────────┬───────────────┬────────┘
          ▼               ▼               ▼               ▼         short-lived
      worker:map      worker:IDOR     worker:SQLi     worker:XSS …  one objective,
          │               │               │               │         fresh context,
          ▼               ▼               ▼               ▼         retired after
     ┌────────────── SANDBOX (§6) · ephemeral Docker, egress=scope ──────────────┐
     │ HTTP proxy · headless browser · HTTP client · PoC runtime · OOB server     │
     │   exposed to workers over MCP · each worker gets only the tools it needs    │
     └───┬────────────────────────────────────────────────────────────────────────┘
         ▼
   ┌──────────── VALIDATORS (§5) — deterministic, non-LLM ────────────┐
   │ IDOR A/B · SQLi oracle · XSS exec-context · SSRF OOB · RCE nonce  │
   │ reproduce ×N on clean session · the trust gate                    │
   └───┬───────────────────────────────────────────────────────────────┘
       ▼   only Status.EXPLOITED passes
   ┌─────────── FINDINGS ───────────┐   CVSS · CWE · PoC · decision log
   └───┬───────────────┬────────────┘
       ▼               ▼
  REPORT/SARIF (§8)   FIX + RETEST (§9) ── replay validator ·
       │               MCP fix handoff · fix PR
       ▼
  ╔═══ cross-cutting ═══════════════════════════════════════════════╗
  ║ GUARDRAILS: command checker · safety judge · panic · impact dial ║
  ║ AUDIT LOG: every decision/action/assumption/evidence (append-only)║
  ║ MODEL LAYER: provider interface · per-task routing · local-first  ║
  ╚══════════════════════════════════════════════════════════════════╝
```

---

## 2. What already exists vs. what the full mix adds

The spine is real code today. The table maps each blueprint capability to a
component and its state.

| Component (`src/paratz/`) | Today | Full-mix additions |
|---|---|---|
| `coordinator.py` | persistent loop, map, dispatch, collect | **consensus** + **dedup** (v0.3) · **budget meter** · **escalation gate** (v0.4) · incremental/diff-aware dispatch (LATER) |
| `agents/` (`mapper`, `sqli`, `idor`) | ephemeral workers, one objective | `xss` (v0.3) · `ssrf`, `authn` (LATER) · `llm_app` / MCP-abuse worker (LATER, flagship niche) |
| `validators/` (`sqli`, `idor`) | deterministic oracles | `xss` exec-context (v0.3) · `ssrf` OOB · `rce` nonce (LATER) · **reproduce-×N** harness · FP-triage pass |
| `http.py` | tagged, rate-limited, A/B auth headers | proxy capture for PoC · advanced auth: TOTP/OTP/SSO (v0.7) |
| `sandbox/` (`noop`) | runs nothing | **real Docker**: ephemeral, repo read-only, egress=scope, no host socket · headless browser container · OOB callback server |
| `llm/` (`stub`) | offline interface | real providers via LiteLLM · **per-task routing** · local-first (GLM/Qwen) |
| `scope.py` / `roe.py` | deny-by-default, accounts | impact levels · testing windows · protected paths |
| `findings.py` / `sarif.py` / `report.py` / `audit.py` | model + SARIF + MD + log | CVSS/CWE fields · finding states · auditor report templates (ISO/NIS2, EN+FR) · recorded PoC |
| *(new)* `context/` | — | code reader · spec parser · **code↔live reconciliation** (v0.5) |
| *(new)* `memory/` | — | run store · auth-pattern memory · compounding knowledge (LATER) |
| *(new)* `threatmodel/` | — | plan generation + editable approval gate (v0.7) |
| *(new)* `mcp/` | — | expose findings/tools over MCP; fix-handoff to coding agents (LATER) |
| *(new)* `serve/` | — | local web UI reading `.paratz/` (LATER) |
| *(new)* `ci/` + Action | — | diff-scoped scan, SARIF upload, exploited-only gate (v0.6) |

Nothing in the full mix forces a rewrite — every addition is a new module or a
field on an existing one. That is the point of having built the spine first.

---

## 3. The four architectural decisions the mix hinges on

### 3.1 Coordinator holds state; workers never do (XBOW)
The persistent **coordinator** owns the global view, the budget, consensus
counts, and dedup. **Workers are disposable** — fresh context, one objective,
retired after the mission so bad assumptions can't compound. This is why we can
run many vectors in parallel without a single agent's drift poisoning the run.
*Already true in code; the mix only adds more worker types and the consensus/
budget bookkeeping in the coordinator.*

### 3.2 Validation is deterministic, separate, and inspectable (XBOW/Shannon)
A worker (LLM) **proposes**; a validator (plain code, no LLM) **proves**. A
candidate becomes a finding only when its validator reproduces the exploit ×N on
a clean session. This is a hard architectural boundary: **no LLM output is ever
trusted as proof.** Every validator ships as a standalone script the user can run
— auditability is a design requirement, not a feature. *This is our moat; it gets
the most engineering care.*

### 3.3 The sandbox is the security boundary, not the prompt (Aikido/PentAGI)
Scope is enforced in `scope.py` **and** at the sandbox's network egress — a
prompt is never the thing standing between an agent and production. Ephemeral
Docker per scan, repo mounted read-only, **no host Docker socket**, browser in
its own container, an OOB callback server inside the sandbox for SSRF/XSS proofs.
*Biggest build gap: `NoopSandbox` → real Docker.*

### 3.4 Everything is model-agnostic and local-first (Tenzai/AWS/Strix)
One provider interface (`llm/`), per-task routing later, and **local open-weight
models as the default path** — so Paratz runs offline/air-gapped and sidesteps
providers that refuse offensive work. No component may hard-depend on a specific
model or a cloud API. *Interface exists; real providers + routing are the build.*

---

## 4. Data & artifacts: the `.paratz/` run directory

One self-contained directory per scan is the contract between CLI, CI, and the
(later) web UI — all three read the same files. No database required for 1.0.

```
.paratz/scan-7a3f/
  roe.yaml              # the authorization this run operated under
  threat_model.md       # generated plan, as approved (consent surface)
  map.json              # discovered surface (endpoints, params)
  findings.json         # proven findings: CVSS, CWE, status, evidence refs
  dropped.json          # candidates discarded + why (honesty, not hidden)
  poc/                  # one runnable script per finding
  audit.log             # append-only: every decision, action, assumption
  report.md  out.sarif  # deliverables
```

This directory **is** the product's memory for a single run; `memory/` (LATER)
indexes across runs for incremental scans and auth reuse.

---

## 5. Build order (how the mix lands on the spine)

Mirrors `docs/DEVELOPMENT-PLAN.md`, now annotated with the architecture piece
each version introduces:

| Version | Blueprint stage it unlocks | New architecture |
|---|---|---|
| v0.3 *(done)* | §4 swarm, §5 validate | XSS worker+validator · consensus · dedup · plan approval gate (UI) |
| v0.4 | §1 map, §2 auth | browser crawler (forms, JS routes, XHR/fetch) · body/JSON inputs · scripted login |
| v0.5 | §4 niche (authz/API) | spec parser (OpenAPI, then GraphQL) · N-role authorization matrix · mass assignment |
| v0.6 | §8 CI, §7 re-test | `ci/` + Action · SARIF gate · validator-replay re-test |
| v0.7 | §3 context | `context/`: code reader + code↔live reconciliation |
| v0.8 | §2 auth, §7 memory | advanced auth · `memory/` |
| first shell tool | §9 guardrails | real Docker sandbox · command checker · escalation gate |
| v1.x | §4 flagship niche | `llm_app` worker (prompt-injection / MCP abuse) · `mcp/` fix-handoff · `serve/` web UI · EN/FR auditor reports |
| v2 | *(out of 1.0 scope)* | internal network / lateral movement — new, higher-risk product line |

Every version stays runnable and is scored on the bench before merge — the spine
guarantees we never have to stop and re-lay the foundation.

---

## 6. Risks this architecture must keep answering

- **Cost / token budget** — the budget meter in the coordinator is load-bearing;
  local models keep it survivable. Measured every run.
- **Sandbox escape / scope leak** — the one failure we refuse to ship with; egress
  filtering + no host socket + read-only repo are non-negotiable.
- **Validator false-confidence** — a validator that "proves" a non-bug is worse
  than a missed bug. Each ships with its own regression fixtures (the in-process
  vulnerable apps) and a strict/loose trade-off documented per class.
- **Model refusal** — routing must degrade gracefully to a local model, never
  stall a run.
- **Dedup across workers** — without it, the swarm reports the same bug N times;
  dedup lives in the coordinator (v0.3) and is tested against the bench.

---

## 7. In one line

The full mix is the **same spine we already built**, with more worker/validator
classes, a real Docker sandbox, a context layer, memory, a threat-model gate, CI,
and an optional local web UI — all hanging off a coordinator that stays the only
stateful thing, and a validation boundary that stays deterministic and
inspectable. Everything a funded SaaS does that we decline (hosting, billing,
internal-network red-teaming, our own model) is absent **by design**, not for
lack of a place to put it.
