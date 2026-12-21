# ARTEX — autonomous offensive framework (deep dive)

Researched on **2026-12-14** (later than the 2026-12-03 corpus; ARTEX was not
yet studied then). Sources in [sources.md](sources.md) under "ARTEX". Figures
and dates are **reported by third parties** (FBI, Microsoft, CrowdStrike, CSA,
SentinelOne, Picus) and **unverified** by us. The architecture notes come from a
public community fork's README (`christian-posta/artex`, upstream
`Autumn-27/ARTEX`, continuation `BaaRai/ARTEX`), read on 2026-12-14; the README
describes design and gates but **not** the tool/skill/MCP file formats, which
would need the source.

## Why it matters to us

ARTEX is the most important recent data point for Paratz because it is the
**closest thing to Paratz that already shipped** — and it is being abused at
scale. It is open-source (AGPL-3.0, like us), self-hosted (like us),
model-agnostic (like us), and "evidence-backed" (like us). The difference is the
whole reason Paratz exists:

- ARTEX reportedly went from targeting to active compromise in **under three
  hours**; one actor (CrowdStrike's "VAPOR PANDA") ran a single controller
  against **200+ organizations**. The FBI issued a flash advisory; Microsoft,
  SentinelOne and Picus all documented state-aligned and criminal use.
- ARTEX's "verified" finding is **model-judged** (a finding is `verified` when
  the model can bind a response + verbatim evidence quote to it). Paratz's is
  **deterministically-proven** (a validator reproduces the exploit; the model
  only proposes). That is our trust boundary and our differentiator.

The lesson is not "don't build this." The capability is commoditized and already
open-source; abstaining changes nothing. The lesson is **which of ARTEX's
engineering choices to borrow, and which of its missing brakes to make
non-optional** so Paratz is useful to defenders without being a turnkey weapon.
Our existing posture (deny-by-default scope, RoE on disk, prove-before-report,
audit log, local-first) already encodes most of this; ARTEX mostly tells us what
to add next.

## What ARTEX is

- Self-hosted, LLM-driven **multi-agent** system. A Go monolith with an embedded
  Next.js console and PostgreSQL. Agent plumbing comes from an SDK (`norma`:
  `agentcore`, `tool`, `permission`, `harness`, `memory`, `transcript`).
- **Planner/worker split**, event-driven. A `goals` agent decomposes the goal
  and extracts scope; a single `planner` turns the goal into **intents**; N
  **worker** goroutines (default 3) each claim one intent, run it, write results
  back, and stop; a `mainagent` handles human-in-the-loop chat. Any graph change
  wakes the planner (debounced). Closes on `prove_goal`.
- **Dual graph.** A shared **asset graph**
  (`root_domain / subdomain / ip / service / app / endpoint`) and a per-task
  **exploration graph** (`goal / intent / fact / finding / hint`, linked by
  `spawns / derived_from / yields / proves`), joined by anchors. Workers can
  search each other's traces (`search_all_worker_traces`). The planner keeps a
  todolist that persists across wake-ups for multi-step chains.
- **Real execution** via a recording MITM proxy (port 8788, generated CA): every
  Bash/HTTP call is captured and bindable as evidence. The Docker image ships
  `nmap`, `nuclei`, `httpx`, `katana`, `ffuf`, `dalfox`, `sqlmap`, `ripgrep`,
  `curl`, `npm`. (Playwright is **not** mentioned in this fork's README, though
  earlier summaries claim headless Chromium.)
- **Extensible:** remote **MCP** tools (HTTP streamable or legacy SSE; env vars
  encrypted at rest), a `skills/` directory of "reusable prompt/playbook
  material" (bind-mounted, preserved across upgrades), per-DB-encrypted "HTTP
  custom tools", memory, and a workspace.
- **Providers:** `anthropic | openai | openai-responses | ollama`, configured as
  UI **profiles** with **ordered failover** and optional **multi-LLM worker
  rotation** (alternate worker intents A/B/A/B). Per-role model override for the
  worker. Token/turn **budgets** per task and per intent.
- **Findings:** carry a proof-of-exploitability level, a verification status and
  a note; `verified` requires bound evidence (bodies gunzipped before the quote
  check). A `retester` agent re-runs findings → `Still reproducible / Fixed /
  Cannot confirm`.

## ARTEX's safety gates (and how Paratz already compares)

ARTEX is not careless — it has real brakes. The problem is that most are
**optional or best-effort**, and the console is a turnkey C2. The table maps
each to Paratz.

| ARTEX gate | What it does | Paratz today |
|---|---|---|
| **Scope rows** | assets outside scope not explored; optional API-only "target gate" refuses unapproved destinations | **Deny-by-default `Scope.authorize`**, enforced in code below any interface (ADR-0008 §1). Stronger: ours is default-on, not opt-in. |
| **Interception gate** | per-tool-call approval; rules match `string` / `regex` / **argv-prefix** (JSON array of 1–8 tokens, single simple command only, flags ignored); records decider (`human/rule/model/system`) | **Not built yet** — Paratz has no shell worker yet. This is the model to copy when we add one (roadmap "command checker", required before 1.0). |
| **Untrusted-output boundary** | tool results wrapped in nonce-tagged markers so the model treats them as data (default on, disable-able) | **Not built** — we have no free-form tool output yet. Adopt before any tool-using worker lands. |
| **Noise governor** | `quiet/balanced/aggressive` req/s caps, jitter, 429/503 backoff honouring `Retry-After`; "best-effort, not a security boundary" | **Not built** — our HTTP is single-threaded and slow by nature today; needed once we parallelise or shell out. |
| **Budgets** | task/intent token+turn caps, forced wrap-up | **Not built** — cheap to add, protects cost and runaway loops. |
| **Secrets at rest** | AES-256-GCM, refuses to start if encrypted data exists without a key | API keys **never stored** (read from env at call time) — different model, arguably safer for a committed config. |
| **Localhost bind, one-time setup token, login rate-limit** | | UI already binds 127.0.0.1 with a per-server launch token and is launch-from-this-machine-only; `--read-only` disables launching. |

**Where ARTEX is weaker than us by design:** no deterministic validator (model
judges its own evidence); raw scanners (nmap/nuclei) are **not** rate-governed;
the untrusted boundary and target gate can be switched **off**; the whole thing
is a polished self-service console. Paratz must keep the opposite defaults:
validator non-negotiable, scope non-negotiable, escalation gated.

## What to borrow (ranked)

1. **Dual-graph state model.** Our coordinator already keeps endpoints +
   findings ad hoc; ARTEX's split of a **shared asset graph** from a **per-task
   exploration graph** (`goal→intent→fact→finding`, with `proves` edges) is a
   clean upgrade that makes chaining, dedup and coverage reporting first-class.
   This is the single most valuable idea. → design doc §"Attack graph".
2. **Generic intent → tool-using worker loop**, *under our validator*. Today our
   workers are hard-coded per vuln class. An ARTEX-style planner that emits
   generic intents, executed by a worker that can call a **gated** toolset, is
   how we get recon (nmap/httpx), content discovery (katana/ffuf) and
   nuclei-style breadth without a bespoke agent per technique — while every
   *finding* still goes through a deterministic validator. → §"Tool-using
   worker".
3. **Interception gate with argv-prefix matching.** Exactly the command-checker
   design our roadmap already requires before 1.0. Copy the semantics (single
   simple command, no pipes/subshells/wrappers, record the decider). → §"Command
   checker".
4. **Untrusted-output boundary (nonce markers), default-on.** Mandatory the
   moment any tool output reaches a model. → §"Prompt-injection boundary".
5. **Noise governor + budgets.** Cheap, and both safety- and cost-relevant. → §.
6. **Provider profiles with failover + per-role rotation.** We already have
   per-role routing; add ordered failover and (optional) worker rotation. → §.
7. **MCP client (remote tools) and skills directory.** Both are user-extension
   points we want anyway (see the user's feature asks). Borrow the *shape*
   (remote HTTP/SSE MCP; a `skills/` dir of playbook material) but bind them
   under scope + the interception gate. → §"MCP" / §"Skills".

## What **not** to borrow

- **Model-judged "verified".** Keep the deterministic validator as the only path
  to a reported finding. ARTEX's evidence-quote check is a good *secondary*
  signal, not a substitute.
- **A turnkey autonomous C2 console** / one-click "go attack". Paratz keeps the
  threat-model approval step, the RoE-on-disk authorization, and
  launch-from-this-machine-only.
- **Ungoverned raw scanners.** If we ship nmap/nuclei, they go behind the noise
  governor and scope egress filter, not around them.
- **Optional safety.** Everything ARTEX makes toggleable (untrusted boundary,
  target gate) we keep **on and non-negotiable** for the offensive paths.

## One-line positioning update

ARTEX proves the market/threat reality the 2026-12-03 research predicted
("swarms of agents that only report what they exploited"), and it is now the
**cautionary twin** of Paratz: same stack, same license, opposite defaults.
Paratz's pitch sharpens to *"the parts of ARTEX a defender can run safely:
deterministic proof, non-negotiable scope, gated escalation, local-first."*
