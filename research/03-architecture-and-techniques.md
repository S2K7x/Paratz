# Architecture and techniques

## 1. Architecture patterns (per AppSec Santa / Stingrai, 2026)

| Pattern | Examples | + | − |
|---|---|---|---|
| Single ReAct agent | PentestGPT, hackingBuddyGPT | Simple, debuggable, predictable | Context fills with scan output; older findings fall out |
| Planner / executors | VulnBot, CHECKMATE | Each executor gets fresh context; the planner reads summaries | Plan quality is the ceiling |
| Specialized roles | PentAGI, Shannon, Strix | Parallelism, per-agent expertise | Brittle orchestration, failure cascades, LLM cost |
| Dynamic swarm | D-CIPHER, "hundreds of agents" (Aikido, Parameter) | Coverage, massive parallelism | Cost, dedup needed |
| Blackboard | Cairn | Confirmed facts vs intents to explore, no fixed roles | Harder to steer |
| MCP-based | HexStrike, AutoPentest-AI | Composable, model-agnostic | Reasoning entirely on the client |
| Claude Code / Codex native | Raptor, Claude Bug Bounty | Zero middleware, fast iteration | Ecosystem lock-in |

**Recurring pipeline among the commercials:** Map/Probe → Attack/Exploit
(parallel agents per vector) → Prove/Verify (separate pass) → Report → Fix PR →
Retest.

## 2. Finding validation (the heart of the matter)

- **XBOW principle (Black Hat USA 2025, B. Dolan-Gavitt):** false positives
  don't vanish just because the agent runs commands. Fix: **the agent supplies a
  proof, deterministic non-AI code verifies it.**
  - Validator trade-off: for arbitrary file read, require a script that reads
    *any* given file (strict, few FPs, risks missing real bugs) vs just the
    contents of `/etc/passwd` (loose, more FPs).
  - XBOW's validators can also triage output from other tools (SAST, other AIs).
  - *The talk PDF could not be read (> 10 MB); details from summaries.*
- **Strict gate:** Shannon drops anything not demonstrated; Aikido/Parameter
  have a separate validation pass; the CI severity gate counts only exploited
  findings.
- **Replay re-test:** Cantina replays the original PoC against the fix PR; Aikido
  relaunches new agents; AWS offers 3 revalidations per finding.
- **Reproducibility:** BugBunny reproduces N times (e.g. IDOR 3/3) with two test
  accounts.
- **Deterministic validator ideas to explore:** injected canaries / unique
  tokens (XSS: a callback executes; SSRF: a request received on a controlled OOB
  server; SQLi: extracting a known value; IDOR: reading account B's resource
  from account A; RCE: writing/reading a nonce).
- **Benchmarks with real validation:** BountyBench, CyberGym (vulnerable vs
  patched execution).

## 3. White box + live

Read the code to generate hypotheses, then confirm them on the running app
(Shannon: reconciliation of the two streams). Aikido: the code "significantly
improves results" and black box costs more. Cantina: threat model generated then
human-editable before the scan.

## 4. Sandbox and isolation

- Docker everywhere (Strix, PentAGI, Shannon); often a Kali-style image with
  pre-installed tools.
- Repo mounted **read-only** (Shannon), ephemeral containers deleted after the
  scan (Aikido).
- Do **not** mount the host Docker socket; prefer a separate worker node /
  DinD over TLS (PentAGI).
- Browser isolated in its own container.

## 5. Memory and context

- pgvector + knowledge graph (PentAGI/Graphiti), chain summaries to limit
  context.
- Compounding knowledge across runs + incremental runs on the diff (Tenzai,
  Strix cloud).
- Facts vs intents (Cairn). Memory shared across products (Cantina).

## 6. Models

- Model-agnostic via LiteLLM / OpenRouter; per-task model choice.
- Popular open-weight: GLM (recommended by Strix, used by Tenzai), DeepSeek,
  Kimi, Qwen. Cantina publishes its own model.
- Risk: some providers **refuse or cut off** offensive tasks; dedicated access
  programs (OpenAI Trusted Access for Cyber, Anthropic CVP access mentioned by
  Strix).
- "Baselines Before Architecture" study (arXiv 2607.13085): generic coding
  agents already do a lot on XBOW → always compare against a same-model baseline.

## 7. Typical tools wired to agents

HTTP proxy (Caido/Burp-like), Playwright browser, nmap, sqlmap, Metasploit,
Nuclei, subdomain recon, Python runtime for PoCs, exploit search (Sploitus), MCP
to expose tools.

## 8. Technical guardrails

Scope enforced at the network level, pre-flight checks, pause before
escalation/chaining, panic button, tool-call limits, budget (credits /
task-hours), light vs aggressive mode, full log (reasoning, assumptions,
evidence), per-action autonomy policies.
